import os
import json
import logging
import uuid
from typing import Optional, List, Dict, Any, Union
from datetime import datetime, timedelta

from dotenv import load_dotenv
from pydantic import BaseModel, Field, ConfigDict, field_validator
from mcp.server.fastmcp import FastMCP, Context

from growwapi import GrowwAPI
import pyotp

# Load environment variables
load_dotenv(".env.local")
load_dotenv(".env")

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("groww_mcp")

# Initialize FastMCP
mcp = FastMCP("groww_mcp")

# --- Configuration & Auth ---

class GrowwConfig:
    def __init__(self):
        self.api_key = os.getenv("GROWW_API_KEY")
        self.api_secret = os.getenv("GROWW_API_SECRET")
        self.api_token = os.getenv("GROWW_API_TOKEN")
        self._client = None

    def get_client(self) -> GrowwAPI:
        if self._client:
            return self._client
        
        token = self.api_token
        if not token:
            if not self.api_key or not self.api_secret:
                raise ValueError("GROWW_API_KEY and GROWW_API_SECRET must be set if GROWW_API_TOKEN is not provided.")
            
            logger.info("Generating new access token...")
            try:
                token = GrowwAPI.get_access_token(
                    api_key=self.api_key,
                    secret=self.api_secret
                )
                logger.info("Access token generated successfully.")
            except Exception as e:
                logger.error(f"Failed to generate access token: {e}")
                raise

        self._client = GrowwAPI(token)
        return self._client

config = GrowwConfig()

# ============================================================
# 🔒 SECURITY LAYER
# ============================================================

class SecurityManager:
    """
    Multi-layer security for trade operations:
    1. PIN verification (local 4-6 digit PIN)
    2. TOTP/OTP via Google Authenticator (phone-based)
    3. Trade confirmation (pending → confirm flow)
    4. Max order value limit
    5. Auto-lock after timeout
    6. Full audit trail logging
    """

    def __init__(self):
        # --- PIN ---
        self.pin = os.getenv("SECURITY_PIN", "")
        if not self.pin:
            logger.warning("⚠️  No SECURITY_PIN set in .env.local! Trading tools will be BLOCKED until you set one.")

        # --- TOTP (Google Authenticator) ---
        self.totp_secret = os.getenv("TOTP_SECRET", "")
        self.totp_enabled = bool(self.totp_secret)
        
        if self.totp_secret:
            self.totp = pyotp.TOTP(self.totp_secret)
            logger.info("✅ TOTP (Google Authenticator) is ENABLED")
        else:
            self.totp = None
            logger.info("ℹ️  TOTP not configured. Run groww_setup_totp to enable phone OTP.")

        # --- Order Limits ---
        self.max_order_value = float(os.getenv("MAX_ORDER_VALUE", "50000"))
        logger.info(f"💰 Max order value limit: ₹{self.max_order_value:,.0f}")

        # --- Session State ---
        self.trading_unlocked = False
        self.unlock_expiry = None
        self.unlock_duration_minutes = int(os.getenv("UNLOCK_DURATION_MINUTES", "5"))

        # --- Pending Orders (confirmation flow) ---
        self.pending_orders: Dict[str, Dict[str, Any]] = {}

        # --- Audit Log ---
        self.trade_log_file = os.getenv("TRADE_LOG_FILE", "trades.log")

        logger.info(f"🔒 Trading is LOCKED. Authenticate to unlock (auto-locks after {self.unlock_duration_minutes} min)")

    # --- Authentication ---

    def authenticate(self, pin: str, otp: Optional[str] = None) -> tuple:
        """Verify PIN + OTP and unlock trading for a limited time."""
        if not self.pin:
            return False, "❌ No SECURITY_PIN configured. Add SECURITY_PIN=<your-pin> to .env.local and restart."

        if pin != self.pin:
            self._log("AUTH_FAILED", {"reason": "wrong_pin"})
            return False, "❌ Wrong PIN. Trading remains locked."

        if self.totp_enabled:
            if not otp:
                return False, "❌ OTP required. Open Google Authenticator on your phone and enter the 6-digit code."
            if not self.totp.verify(otp, valid_window=1):
                self._log("AUTH_FAILED", {"reason": "wrong_otp"})
                return False, "❌ Invalid OTP. Check Google Authenticator for the current code."

        self.trading_unlocked = True
        self.unlock_expiry = datetime.now() + timedelta(minutes=self.unlock_duration_minutes)
        self._log("AUTH_SUCCESS", {"unlocked_until": self.unlock_expiry.isoformat()})

        expiry_str = self.unlock_expiry.strftime("%I:%M %p")
        msg = f"✅ Trading UNLOCKED until {expiry_str} ({self.unlock_duration_minutes} minutes).\n"
        msg += "You can now place, modify, or cancel orders."
        return True, msg

    def lock(self) -> str:
        """Immediately lock trading."""
        self.trading_unlocked = False
        self.unlock_expiry = None
        self.pending_orders.clear()
        self._log("LOCKED", {})
        return "🔒 Trading is now LOCKED. All pending order confirmations cleared."

    def is_unlocked(self) -> bool:
        """Check if trading session is still active."""
        if not self.trading_unlocked:
            return False
        if datetime.now() > self.unlock_expiry:
            self.trading_unlocked = False
            self.unlock_expiry = None
            logger.info("🔒 Trading auto-locked (session expired)")
            return False
        return True

    def require_unlock(self) -> Optional[str]:
        """Returns an error message if trading is locked, None if unlocked."""
        if not self.pin:
            return "🚫 BLOCKED: No SECURITY_PIN is configured. Add SECURITY_PIN=<your-pin> to .env.local and restart the server."
        if not self.is_unlocked():
            remaining = ""
            msg = "🔒 Trading is LOCKED. To unlock, ask the user to authenticate:\n"
            msg += "→ Use the `groww_authenticate` tool with their PIN"
            if self.totp_enabled:
                msg += " + OTP from Google Authenticator"
            return msg
        return None

    # --- Order Confirmation Flow ---

    def create_pending_order(self, order_type: str, details: Dict[str, Any]) -> str:
        """Stage an order for confirmation. Returns a trade_id."""
        trade_id = f"TRD-{uuid.uuid4().hex[:8].upper()}"
        self.pending_orders[trade_id] = {
            "trade_id": trade_id,
            "order_type": order_type,
            "details": details,
            "created_at": datetime.now().isoformat(),
            "status": "PENDING_CONFIRMATION"
        }
        self._log("ORDER_STAGED", {"trade_id": trade_id, **details})
        return trade_id

    def confirm_order(self, trade_id: str) -> Optional[Dict[str, Any]]:
        """Confirm and return a pending order. Returns None if not found."""
        order = self.pending_orders.pop(trade_id, None)
        if order:
            self._log("ORDER_CONFIRMED", {"trade_id": trade_id})
        return order

    def reject_order(self, trade_id: str) -> bool:
        """Reject/cancel a pending order."""
        order = self.pending_orders.pop(trade_id, None)
        if order:
            self._log("ORDER_REJECTED", {"trade_id": trade_id})
            return True
        return False

    # --- Order Value Check ---

    def check_order_value(self, quantity: int, price: float) -> Optional[str]:
        """Check if order value exceeds the limit."""
        if price and price > 0:
            total = quantity * price
            if total > self.max_order_value:
                return f"🚫 Order value ₹{total:,.2f} exceeds your safety limit of ₹{self.max_order_value:,.0f}. Adjust MAX_ORDER_VALUE in .env.local to increase."
        return None

    # --- TOTP Setup ---

    def generate_totp_secret(self) -> Dict[str, str]:
        """Generate a new TOTP secret for Google Authenticator setup."""
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(
            name="GrowwMCP",
            issuer_name="Groww MCP Server"
        )
        return {
            "secret": secret,
            "qr_uri": uri,
            "instructions": (
                "📱 SETUP STEPS:\n"
                "1. Install 'Google Authenticator' on your phone (free app)\n"
                "2. Open the app → tap '+' → 'Enter setup key'\n"
                f"3. Account name: GrowwMCP\n"
                f"4. Secret key: {secret}\n"
                "5. Type: Time-based (default)\n"
                "6. Tap 'Add'\n\n"
                f"Then add this to your .env.local file:\n"
                f"TOTP_SECRET={secret}\n\n"
                "Restart the server after adding. Done!"
            )
        }

    # --- Audit Logging ---

    def _log(self, action: str, details: Dict[str, Any]):
        """Append to audit log file."""
        try:
            entry = {
                "timestamp": datetime.now().isoformat(),
                "action": action,
                "details": details
            }
            with open(self.trade_log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.error(f"Failed to write trade log: {e}")

    def get_status(self) -> Dict[str, Any]:
        """Get current security status."""
        return {
            "trading_locked": not self.is_unlocked(),
            "totp_enabled": self.totp_enabled,
            "max_order_value": self.max_order_value,
            "unlock_duration_minutes": self.unlock_duration_minutes,
            "pending_orders": len(self.pending_orders),
            "session_expires": self.unlock_expiry.strftime("%I:%M %p") if self.unlock_expiry and self.is_unlocked() else None,
            "pin_configured": bool(self.pin),
        }


security = SecurityManager()

# --- Shared Pydantic Models ---

class StandardInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra='forbid')

class PaginationInput(StandardInput):
    page: Optional[int] = Field(default=0, ge=0, description="Page number (0-indexed)")
    page_size: Optional[int] = Field(default=25, ge=1, le=50, description="Items per page")

class SegmentInput(StandardInput):
    segment: str = Field(..., description="Market segment (e.g., 'CASH', 'FNO')")

# --- Helper Functions ---

def format_response(data: Any, title: str) -> str:
    """Formats data as a readable Markdown string."""
    if not data:
        return f"# {title}\n\nNo data found."
    
    if isinstance(data, list):
        if not data:
            return f"# {title}\n\nEmpty list."
        # Simple table for lists of dicts
        if isinstance(data[0], dict):
            headers = data[0].keys()
            header_row = "| " + " | ".join(headers) + " |"
            separator = "| " + " | ".join(["---"] * len(headers)) + " |"
            rows = []
            for item in data:
                row = "| " + " | ".join(str(item.get(h, "")) for h in headers) + " |"
                rows.append(row)
            return f"# {title}\n\n{header_row}\n{separator}\n" + "\n".join(rows)
    
    return f"# {title}\n\n```json\n{json.dumps(data, indent=2)}\n```"

# ============================================================
# 🔐 SECURITY TOOLS
# ============================================================

@mcp.tool(name="groww_authenticate")
async def groww_authenticate(pin: str, otp: Optional[str] = None) -> str:
    """
    🔐 Authenticate to unlock trading for a limited time.
    
    Required before placing, modifying, or cancelling any orders.
    
    Args:
        pin: Your security PIN (set in .env.local)
        otp: 6-digit code from Google Authenticator (if TOTP is enabled)
    """
    success, message = security.authenticate(pin, otp)
    return message

@mcp.tool(name="groww_lock_trading")
async def groww_lock_trading() -> str:
    """🔒 Immediately lock trading. No more orders until re-authenticated."""
    return security.lock()

@mcp.tool(name="groww_security_status")
async def groww_security_status() -> str:
    """📊 Check the current security status (locked/unlocked, TOTP, limits)."""
    status = security.get_status()
    return format_response(status, "🔒 Security Status")

@mcp.tool(name="groww_setup_totp")
async def groww_setup_totp() -> str:
    """
    📱 Generate a new TOTP secret for Google Authenticator setup.
    
    This gives you phone-based OTP. After setup, you'll need both 
    your PIN + the 6-digit code from your phone to unlock trading.
    """
    result = security.generate_totp_secret()
    return result["instructions"]

@mcp.tool(name="groww_confirm_trade")
async def groww_confirm_trade(trade_id: str) -> str:
    """
    ✅ Confirm a pending trade order. The trade_id is provided when an order is staged.
    
    Args:
        trade_id: The trade ID (e.g., TRD-A1B2C3D4) from the order staging step
    """
    # Check unlock
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    order = security.confirm_order(trade_id)
    if not order:
        return f"❌ Trade ID `{trade_id}` not found or already processed. Current pending orders: {list(security.pending_orders.keys())}"

    # Now actually execute the order
    try:
        client = config.get_client()
        details = order["details"]
        order_type = order["order_type"]

        if order_type == "PLACE":
            result = client.place_order(**details)
            security._log("ORDER_EXECUTED", {"trade_id": trade_id, "result": str(result)})
            return format_response(result, f"✅ Order EXECUTED (Trade: {trade_id})")
        
        elif order_type == "MODIFY":
            result = client.modify_order(**details)
            security._log("ORDER_MODIFIED", {"trade_id": trade_id, "result": str(result)})
            return format_response(result, f"✅ Order MODIFIED (Trade: {trade_id})")
        
        elif order_type == "CANCEL":
            result = client.cancel_order(**details)
            security._log("ORDER_CANCELLED", {"trade_id": trade_id, "result": str(result)})
            return format_response(result, f"✅ Order CANCELLED (Trade: {trade_id})")
        
        elif order_type == "SMART_CREATE":
            result = client.create_smart_order(**details)
            security._log("SMART_ORDER_CREATED", {"trade_id": trade_id, "result": str(result)})
            return format_response(result, f"✅ Smart Order CREATED (Trade: {trade_id})")
        
        elif order_type == "SMART_CANCEL":
            result = client.cancel_smart_order(**details)
            security._log("SMART_ORDER_CANCELLED", {"trade_id": trade_id, "result": str(result)})
            return format_response(result, f"✅ Smart Order CANCELLED (Trade: {trade_id})")
        
        else:
            return f"❌ Unknown order type: {order_type}"

    except Exception as e:
        security._log("ORDER_FAILED", {"trade_id": trade_id, "error": str(e)})
        return f"❌ Order execution failed: {str(e)}"

@mcp.tool(name="groww_reject_trade")
async def groww_reject_trade(trade_id: str) -> str:
    """
    ❌ Reject/cancel a pending trade order before it executes.
    
    Args:
        trade_id: The trade ID to reject
    """
    if security.reject_order(trade_id):
        return f"🚫 Trade `{trade_id}` has been REJECTED. Order will NOT execute."
    return f"❌ Trade ID `{trade_id}` not found."

@mcp.tool(name="groww_view_pending_trades")
async def groww_view_pending_trades() -> str:
    """📋 View all pending trade orders awaiting confirmation."""
    if not security.pending_orders:
        return "No pending trades. All clear."
    
    result = []
    for tid, order in security.pending_orders.items():
        result.append({
            "trade_id": tid,
            "type": order["order_type"],
            "created_at": order["created_at"],
            "details": order["details"]
        })
    return format_response(result, "📋 Pending Trades (Awaiting Confirmation)")

@mcp.tool(name="groww_view_trade_log")
async def groww_view_trade_log(last_n: Optional[int] = 20) -> str:
    """
    📝 View recent entries from the trade audit log.
    
    Args:
        last_n: Number of recent log entries to show (default: 20)
    """
    try:
        if not os.path.exists(security.trade_log_file):
            return "No trade log entries yet."
        
        with open(security.trade_log_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
        
        entries = []
        for line in lines[-last_n:]:
            try:
                entries.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue
        
        return format_response(entries, f"📝 Trade Audit Log (Last {last_n})")
    except Exception as e:
        return f"Error reading trade log: {str(e)}"

# ============================================================
# 💼 ACCOUNT & PORTFOLIO TOOLS (Read-only — no auth required)
# ============================================================

@mcp.tool(name="groww_get_profile")
async def groww_get_profile() -> str:
    """Get the user's Groww profile details."""
    try:
        client = config.get_client()
        profile = client.get_user_profile()
        return format_response(profile, "User Profile")
    except Exception as e:
        return f"Error fetching profile: {str(e)}"

@mcp.tool(name="groww_get_balance")
async def groww_get_balance() -> str:
    """Get available margin and balance details for the user."""
    try:
        client = config.get_client()
        balance = client.get_available_margin_details()
        return format_response(balance, "Account Balance & Margin")
    except Exception as e:
        return f"Error fetching balance: {str(e)}"

@mcp.tool(name="groww_get_holdings")
async def groww_get_holdings() -> str:
    """Get all current equity holdings of the user."""
    try:
        client = config.get_client()
        holdings = client.get_holdings_for_user()
        return format_response(holdings, "Equity Holdings")
    except Exception as e:
        return f"Error fetching holdings: {str(e)}"

@mcp.tool(name="groww_get_positions")
async def groww_get_positions(params: SegmentInput) -> str:
    """
    Get user positions for a specific segment.
    
    Args:
        params: segment (e.g., 'CASH', 'FNO')
    """
    try:
        client = config.get_client()
        positions = client.get_positions_for_user(segment=params.segment)
        return format_response(positions, f"Positions - {params.segment}")
    except Exception as e:
        return f"Error fetching positions: {str(e)}"

# ============================================================
# 📦 ORDER MANAGEMENT TOOLS (🔒 Secured — auth + confirmation)
# ============================================================

# --- Order Models ---

class StandardOrderInput(StandardInput):
    validity: str = Field("DAY", description="Order validity (e.g., 'DAY', 'IOC')")
    exchange: str = Field(..., description="Exchange (e.g., 'NSE', 'BSE')")
    order_type: str = Field(..., description="Order type (e.g., 'LIMIT', 'MARKET', 'SL', 'SL_M')")
    product: str = Field(..., description="Product type (e.g., 'CASH', 'MIS', 'CNC')")
    quantity: int = Field(..., gt=0, description="Order quantity")
    segment: str = Field(..., description="Market segment (e.g., 'CASH', 'FNO')")
    trading_symbol: str = Field(..., description="Trading symbol (e.g., 'RELIANCE')")
    transaction_type: str = Field(..., description="Transaction type ('BUY', 'SELL')")
    price: Optional[float] = Field(0.0, description="Order price (required for LIMIT)")
    trigger_price: Optional[float] = Field(None, description="Trigger price (required for SL/SL_M)")
    order_reference_id: Optional[str] = Field(None, description="Client reference ID")

# --- Order Management Tools ---

@mcp.tool(name="groww_place_order")
async def groww_place_order(order: StandardOrderInput) -> str:
    """
    🔒 Place a new standard order (Equity, FNO).
    
    SECURITY: Requires authentication + confirmation.
    The order is first staged for review. Use groww_confirm_trade to execute.
    
    Args:
        order: StandardOrderInput containing all order details.
    """
    # Security check
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    # Order value limit check
    value_msg = security.check_order_value(order.quantity, order.price or 0)
    if value_msg:
        return value_msg

    # Stage the order for confirmation
    details = {
        "validity": order.validity,
        "exchange": order.exchange,
        "order_type": order.order_type,
        "product": order.product,
        "quantity": order.quantity,
        "segment": order.segment,
        "trading_symbol": order.trading_symbol,
        "transaction_type": order.transaction_type,
        "price": order.price,
        "trigger_price": order.trigger_price,
        "order_reference_id": order.order_reference_id
    }

    trade_id = security.create_pending_order("PLACE", details)

    est_value = f"₹{order.quantity * (order.price or 0):,.2f}" if order.price else "Market Price"

    return (
        f"⚠️ **ORDER STAGED FOR CONFIRMATION**\n\n"
        f"**Trade ID:** `{trade_id}`\n"
        f"**Action:** {order.transaction_type} {order.quantity}x {order.trading_symbol}\n"
        f"**Type:** {order.order_type} | **Exchange:** {order.exchange}\n"
        f"**Price:** {order.price or 'MARKET'} | **Est. Value:** {est_value}\n"
        f"**Segment:** {order.segment} | **Product:** {order.product}\n\n"
        f"👉 To EXECUTE: call `groww_confirm_trade` with trade_id = `{trade_id}`\n"
        f"👉 To CANCEL: call `groww_reject_trade` with trade_id = `{trade_id}`"
    )

@mcp.tool(name="groww_modify_order")
async def groww_modify_order(
    groww_order_id: str,
    segment: str,
    order_type: str,
    quantity: int,
    price: Optional[float] = None,
    trigger_price: Optional[float] = None
) -> str:
    """
    🔒 Modify an existing pending order.
    
    SECURITY: Requires authentication + confirmation.
    """
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    details = {
        "groww_order_id": groww_order_id,
        "segment": segment,
        "order_type": order_type,
        "quantity": quantity,
        "price": price,
        "trigger_price": trigger_price
    }

    trade_id = security.create_pending_order("MODIFY", details)

    return (
        f"⚠️ **ORDER MODIFICATION STAGED**\n\n"
        f"**Trade ID:** `{trade_id}`\n"
        f"**Groww Order:** {groww_order_id}\n"
        f"**New Qty:** {quantity} | **New Price:** {price or 'unchanged'}\n\n"
        f"👉 To EXECUTE: call `groww_confirm_trade` with trade_id = `{trade_id}`\n"
        f"👉 To CANCEL: call `groww_reject_trade` with trade_id = `{trade_id}`"
    )

@mcp.tool(name="groww_cancel_order")
async def groww_cancel_order(groww_order_id: str, segment: str) -> str:
    """
    🔒 Cancel an existing pending order.
    
    SECURITY: Requires authentication + confirmation.
    """
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    details = {
        "groww_order_id": groww_order_id,
        "segment": segment
    }

    trade_id = security.create_pending_order("CANCEL", details)

    return (
        f"⚠️ **ORDER CANCELLATION STAGED**\n\n"
        f"**Trade ID:** `{trade_id}`\n"
        f"**Groww Order:** {groww_order_id}\n\n"
        f"👉 To EXECUTE: call `groww_confirm_trade` with trade_id = `{trade_id}`\n"
        f"👉 To CANCEL: call `groww_reject_trade` with trade_id = `{trade_id}`"
    )

# --- Smart Order (GTT/OCO) Tools ---

@mcp.tool(name="groww_create_smart_order")
async def groww_create_smart_order(
    smart_order_type: str,
    segment: str,
    trading_symbol: str,
    quantity: int,
    product_type: str,
    exchange: str,
    duration: str,
    trigger_price: Optional[str] = None,
    trigger_direction: Optional[str] = None,
    order: Optional[Dict[str, Any]] = None,
    target: Optional[Dict[str, Any]] = None,
    stop_loss: Optional[Dict[str, Any]] = None,
    transaction_type: Optional[str] = None
) -> str:
    """
    🔒 Create a Smart Order (GTT or OCO).
    
    SECURITY: Requires authentication + confirmation.
    
    For GTT: Provide trigger_price, trigger_direction, order.
    For OCO: Provide target, stop_loss, transaction_type.
    """
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    details = {
        "smart_order_type": smart_order_type,
        "segment": segment,
        "trading_symbol": trading_symbol,
        "quantity": quantity,
        "product_type": product_type,
        "exchange": exchange,
        "duration": duration,
        "trigger_price": trigger_price,
        "trigger_direction": trigger_direction,
        "order": order,
        "target": target,
        "stop_loss": stop_loss,
        "transaction_type": transaction_type
    }

    trade_id = security.create_pending_order("SMART_CREATE", details)

    return (
        f"⚠️ **SMART ORDER STAGED**\n\n"
        f"**Trade ID:** `{trade_id}`\n"
        f"**Type:** {smart_order_type} | **Symbol:** {trading_symbol}\n"
        f"**Qty:** {quantity} | **Trigger:** {trigger_price or 'N/A'}\n\n"
        f"👉 To EXECUTE: call `groww_confirm_trade` with trade_id = `{trade_id}`\n"
        f"👉 To CANCEL: call `groww_reject_trade` with trade_id = `{trade_id}`"
    )

@mcp.tool(name="groww_cancel_smart_order")
async def groww_cancel_smart_order(segment: str, smart_order_type: str, smart_order_id: str) -> str:
    """
    🔒 Cancel an existing Smart Order (GTT/OCO).
    
    SECURITY: Requires authentication + confirmation.
    """
    lock_msg = security.require_unlock()
    if lock_msg:
        return lock_msg

    details = {
        "segment": segment,
        "smart_order_type": smart_order_type,
        "smart_order_id": smart_order_id
    }

    trade_id = security.create_pending_order("SMART_CANCEL", details)

    return (
        f"⚠️ **SMART ORDER CANCELLATION STAGED**\n\n"
        f"**Trade ID:** `{trade_id}`\n"
        f"**Smart Order ID:** {smart_order_id}\n\n"
        f"👉 To EXECUTE: call `groww_confirm_trade` with trade_id = `{trade_id}`\n"
        f"👉 To CANCEL: call `groww_reject_trade` with trade_id = `{trade_id}`"
    )

@mcp.tool(name="groww_get_smart_order_list")
async def groww_get_smart_order_list(
    smart_order_type: Optional[str] = None,
    segment: Optional[str] = None,
    status: Optional[str] = None,
    page: Optional[int] = 0,
    page_size: Optional[int] = 25
) -> str:
    """List Smart Orders (GTT/OCO) with optional filters."""
    try:
        client = config.get_client()
        result = client.get_smart_order_list(
            smart_order_type=smart_order_type,
            segment=segment,
            status=status,
            page=page,
            page_size=page_size
        )
        return format_response(result, "Smart Order List")
    except Exception as e:
        return f"Error fetching smart orders: {str(e)}"

# ============================================================
# 📊 MARKET DATA & FNO TOOLS (Read-only — no auth required)
# ============================================================

@mcp.tool(name="groww_get_quote")
async def groww_get_quote(trading_symbol: str, exchange: str, segment: str) -> str:
    """Fetch the latest quote data for an instrument."""
    try:
        client = config.get_client()
        result = client.get_quote(trading_symbol=trading_symbol, exchange=exchange, segment=segment)
        return format_response(result, f"Quote: {trading_symbol}")
    except Exception as e:
        return f"Error fetching quote: {str(e)}"

@mcp.tool(name="groww_get_ltp")
async def groww_get_ltp(symbols: List[str], segment: str) -> str:
    """
    Fetch the Last Traded Price (LTP) for a list of symbols.
    
    Args:
        symbols: List of symbols (e.g., ['NSE_RELIANCE', 'NSE_INFY'])
        segment: Market segment (CASH, FNO)
    """
    try:
        client = config.get_client()
        result = client.get_ltp(exchange_trading_symbols=tuple(symbols), segment=segment)
        return format_response(result, "LTP Data")
    except Exception as e:
        return f"Error fetching LTP: {str(e)}"

@mcp.tool(name="groww_get_ohlc")
async def groww_get_ohlc(symbols: List[str], segment: str) -> str:
    """Fetch OHLC data for a list of instruments."""
    try:
        client = config.get_client()
        result = client.get_ohlc(exchange_trading_symbols=tuple(symbols), segment=segment)
        return format_response(result, "OHLC Data")
    except Exception as e:
        return f"Error fetching OHLC: {str(e)}"

@mcp.tool(name="groww_get_historical_candles")
async def groww_get_historical_candles(
    exchange: str,
    segment: str,
    groww_symbol: str,
    start_time: str,
    end_time: str,
    candle_interval: str
) -> str:
    """
    Get bulk historical candle data.
    
    Args:
        start_time, end_time: Format 'yyyy-MM-dd HH:mm:ss'
        candle_interval: e.g., '1minute', '5minute', '1day'
    """
    try:
        client = config.get_client()
        result = client.get_historical_candles(
            exchange=exchange,
            segment=segment,
            groww_symbol=groww_symbol,
            start_time=start_time,
            end_time=end_time,
            candle_interval=candle_interval
        )
        return format_response(result, f"Historical Candles: {groww_symbol}")
    except Exception as e:
        return f"Error fetching historical candles: {str(e)}"

@mcp.tool(name="groww_get_option_chain")
async def groww_get_option_chain(exchange: str, underlying: str, expiry_date: str) -> str:
    """Fetch option chain data for FNO contracts."""
    try:
        client = config.get_client()
        result = client.get_option_chain(exchange=exchange, underlying=underlying, expiry_date=expiry_date)
        return format_response(result, f"Option Chain: {underlying} ({expiry_date})")
    except Exception as e:
        return f"Error fetching option chain: {str(e)}"

@mcp.tool(name="groww_get_greeks")
async def groww_get_greeks(exchange: str, underlying: str, trading_symbol: str, expiry: str) -> str:
    """Fetch Greeks data for a specific option contract."""
    try:
        client = config.get_client()
        result = client.get_greeks(
            exchange=exchange,
            underlying=underlying,
            trading_symbol=trading_symbol,
            expiry=expiry
        )
        return format_response(result, f"Greeks: {trading_symbol}")
    except Exception as e:
        return f"Error fetching Greeks: {str(e)}"

@mcp.tool(name="groww_get_expiries")
async def groww_get_expiries(exchange: str, underlying_symbol: str, year: Optional[int] = None, month: Optional[int] = None) -> str:
    """Get available expiry dates for FNO contracts."""
    try:
        client = config.get_client()
        result = client.get_expiries(
            exchange=exchange,
            underlying_symbol=underlying_symbol,
            year=year,
            month=month
        )
        return format_response(result, f"Expiries: {underlying_symbol}")
    except Exception as e:
        return f"Error fetching expiries: {str(e)}"

@mcp.tool(name="groww_get_contracts")
async def groww_get_contracts(exchange: str, underlying_symbol: str, expiry_date: str) -> str:
    """Get available contracts for a specific underlying and expiry date."""
    try:
        client = config.get_client()
        result = client.get_contracts(
            exchange=exchange,
            underlying_symbol=underlying_symbol,
            expiry_date=expiry_date
        )
        return format_response(result, f"Contracts: {underlying_symbol} ({expiry_date})")
    except Exception as e:
        return f"Error fetching contracts: {str(e)}"

if __name__ == "__main__":
    mcp.run('sse')

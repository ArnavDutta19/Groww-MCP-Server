# Groww MCP Server (Python)

Ask Claude questions about your Groww account in plain English. 

This project connects your Groww trading account to Claude (or any AI that supports MCP). Once set up, you can ask Claude to check your balance, view your holdings, get live market data, and place trades.

## Security Features

This server includes multiple layers of security to protect your account:
- PIN Authentication: Required before executing any trade.
- Phone OTP (TOTP): Google Authenticator integration for two-factor authentication.
- Trade Confirmation: Every order must be explicitly confirmed before execution.
- Max Order Limit: Orders above your configured limit (e.g., 25000 INR) are automatically blocked.
- Auto-Lock: Trading sessions lock automatically after a timeout period.
- Audit Trail: All trade attempts are logged locally in a file.

## Setup Guide

**Step 1: Download the Code**
Clone the repository using Git, or download the ZIP from GitHub:
```bash
git clone https://github.com/ArnavDutta19/Groww-MCP-Server.git
cd Groww-MCP-Server
```

**Step 2: Install uv**
Install the `uv` package manager from: https://docs.astral.sh/uv/getting-started/installation/

**Step 3: Get API Keys**
Generate your API Key and API Secret from: https://groww.in/trade-api/api-keys

**Step 4: Configure Local Environment**
Create a `.env.local` file in the project directory and add your credentials:
```env
GROWW_API_KEY=your_api_key_here
GROWW_API_SECRET=your_api_secret_here

# Security Settings
SECURITY_PIN=1234
MAX_ORDER_VALUE=25000
UNLOCK_DURATION_MINUTES=5
```

**Step 5: Install Dependencies and Start the Server**
Run the following commands:
```bash
uv sync
uv run main.py
```
Keep this terminal window open while using Claude.

**Step 6: Connect Claude Desktop**
Open Claude Desktop, go to Settings -> Developer -> Edit Config. Add the following to your configuration file:
```json
{
  "mcpServers": {
    "groww_mcp": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8000/sse"
      ]
    }
  }
}
```
Restart Claude Desktop to apply the changes.

**Step 7: Trade and Explore**
Start a chat with Claude and ask:
- "What is my current Groww balance?"
- "Authenticate my Groww account" (to unlock trading)
- "Buy 5 shares of INFY at market price"

## Disclaimer

This is an unofficial, community-built wrapper for the Groww Trade API. It is not affiliated with or endorsed by Groww. Trading involves financial risk. Use this tool at your own discretion.

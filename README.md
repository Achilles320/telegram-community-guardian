# Community Guardian
Telegram anti-spam verification bot. Test in a private supergroup before production.

Render Python web service: build `pip install -r requirements.txt`, start `python bot.py`.

Environment variables: BOT_TOKEN, WEBHOOK_SECRET (random 32+ alphanumeric characters), CHAT_ID (numeric supergroup ID). Never commit secrets. Render supplies RENDER_EXTERNAL_URL.

Grant the bot Delete Messages and Ban Users permissions. New members are restricted for 10 minutes; arithmetic verification expires after 5 minutes. Correct answers lift the bot's restriction. The temporary restriction expires automatically for safety. Basic seed-phrase solicitation filtering is enabled. This is a test version, not a complete anti-spam solution. Use an always-on service for production.

import os
import krakenex

KRAKEN_API_KEY = os.getenv("KRAKEN_API_KEY", "your_kraken_api_key_placeholder")
KRAKEN_API_SECRET = os.environ.get("KRAKEN_API_SECRET", "placeholder_kraken_secret")

client = krakenex.API(key=KRAKEN_API_KEY, secret=KRAKEN_API_SECRET)

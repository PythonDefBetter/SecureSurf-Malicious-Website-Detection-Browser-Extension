from datetime import datetime
import logging

# Top 100 trusted websites (partial, you can extend)
TRUSTED_DOMAINS = {
    "www.google.com", "google.com", "www.youtube.com", "youtube.com",
    "www.facebook.com", "facebook.com", "www.instagram.com", "instagram.com",
    "www.amazon.com", "amazon.com", "www.wikipedia.org", "wikipedia.org",
    "www.reddit.com", "reddit.com", "www.twitter.com", "twitter.com",
    "www.linkedin.com", "linkedin.com", "www.netflix.com", "netflix.com",
    "www.microsoft.com", "microsoft.com", "www.apple.com", "apple.com",
    "www.stackoverflow.com", "stackoverflow.com", "www.bing.com", "bing.com",
    "www.yahoo.com", "yahoo.com", "www.office.com", "office.com",
    "www.adobe.com", "adobe.com", "www.whatsapp.com", "whatsapp.com",
    "www.dropbox.com", "dropbox.com", "www.quora.com", "quora.com",
    "www.zoom.us", "zoom.us", "www.tiktok.com", "tiktok.com",
    "www.paypal.com", "paypal.com", "www.amazon.in", "amazon.in",
    "www.google.co.in", "google.co.in", "www.ndtv.com", "ndtv.com",
    "www.flipkart.com", "flipkart.com", "www.espn.com", "espn.com",
    "www.hindustantimes.com", "hindustantimes.com", "www.timesofindia.com", "timesofindia.com",
    "www.icicibank.com", "icicibank.com", "www.hdfcbank.com", "hdfcbank.com",
    "www.airbnb.com", "airbnb.com", "www.booking.com", "booking.com",
    "www.snapdeal.com", "snapdeal.com", "www.indiatimes.com", "indiatimes.com",
    "www.nytimes.com", "nytimes.com", "www.bbc.com", "bbc.com",
    "www.cnn.com", "cnn.com", "www.zerodha.com", "zerodha.com",
    "www.swiggy.com", "swiggy.com", "www.zomato.com", "zomato.com"
    # You can add more here
}

def analyze(data, domain):
    domain = domain.lower()

    if domain in TRUSTED_DOMAINS:
        logging.info("✅ Whitelisted domain — verdict: safe")
        return "safe"

    if data.get("early_flag"):
        logging.info("⚠️ Early keyword match triggered — verdict: malicious")
        return "malicious"

    failed = sum(data.get(key) == "error" for key in ["whois", "dns"])
    logging.info("[*] WHOIS/DNS failures: %d", failed)

    if failed >= 2:
        logging.info("⚠️ Critical info unavailable — verdict: unable to determine")
        return "unable to determine"

    # Suspicious TLDs
    if any(domain.endswith(tld) for tld in [".xyz", ".top", ".tk", ".ml", ".gq"]):
        logging.info("⚠️ Suspicious TLD — verdict: malicious")
        return "malicious"

    try:
        creation = data["whois"].get("creation_date")
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            age_days = (datetime.now() - creation).days
            if age_days < 30:
                logging.info("⚠️ Domain too new (%d days) — verdict: malicious", age_days)
                return "malicious"
    except Exception as e:
        logging.warning("WHOIS age check skipped: %s", e)

    logging.info("✅ Verdict: safe")
    return "safe"

import whois
import socket
import ssl
import logging

def extract_data(domain):
    data = {}
    domain_lower = domain.lower()
    logging.info("[*] Running extract_data for domain: %s", domain)

    # Early keyword filter
    suspicious_keywords = ["evil", "phish", "testphp", "malware", "hacker", "fraud", "login"]
    if any(word in domain_lower for word in suspicious_keywords):
        logging.info("[!] Early exit triggered: suspicious keyword in domain")
        data["early_flag"] = True
        return data

    # WHOIS
    try:
        info = whois.whois(domain)
        data["whois"] = info
    except Exception as e:
        logging.warning("WHOIS failed: %s", e)
        data["whois"] = "error"

    # DNS using socket
    try:
        ip = socket.gethostbyname(domain)
        data["dns"] = [ip]
    except Exception as e:
        logging.warning("DNS resolution failed (socket): %s", e)
        data["dns"] = "error"

    # SSL check
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                data["ssl"] = cert
    except Exception as e:
        logging.warning("SSL cert fetch failed: %s", e)
        data["ssl"] = "error"

    return data

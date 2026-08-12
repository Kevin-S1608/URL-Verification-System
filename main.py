from urllib.parse import urlparse
import ipaddress
import pandas as pd
import os

# Get URL from user
url = input("Enter a URL: ").strip()

# Basic URL validation
parsed_url = urlparse(url)

if parsed_url.scheme not in ["http", "https"] or not parsed_url.netloc:
    print("\n❌ Invalid URL!")
    print("Please enter a URL like: https://example.com")
    exit()

print("\n--- URL ANALYSIS ---")
print("Protocol:", parsed_url.scheme)
print("Domain:", parsed_url.netloc)
print("Path:", parsed_url.path)

# Risk score
risk_score = 0

# HTTPS check
if parsed_url.scheme == "https":
    print("HTTPS: SAFE ✅")
else:
    print("HTTPS: WARNING ⚠️")
    risk_score += 20

# IP address check
try:
    ipaddress.ip_address(parsed_url.hostname)
    print("IP Address: WARNING ⚠️")
    risk_score += 30
except ValueError:
    print("IP Address: Not detected ✅")

# Suspicious keyword check
suspicious_words = [
    "login",
    "verify",
    "password",
    "account",
    "update",
    "secure"
]

url_lower = url.lower()

found_words = []

for word in suspicious_words:
    if word in url_lower:
        found_words.append(word)

if found_words:
    print("Suspicious Keywords: WARNING ⚠️")
    print("Found:", ", ".join(found_words))
    risk_score += 15
else:
    print("Suspicious Keywords: None detected ✅")

# URL length check
url_length = len(url)

print("URL Length:", url_length)

if url_length > 100:
    print("URL Length: WARNING ⚠️")
    risk_score += 10
else:
    print("URL Length: Normal ✅")

# Subdomain check
domain_parts = parsed_url.hostname.split(".")

if len(domain_parts) > 3:
    print("Subdomains: WARNING ⚠️")
    print("Number of domain parts:", len(domain_parts))
    risk_score += 10
else:
    print("Subdomains: Normal ✅")

# Special character check
special_characters = "@%_-="

special_count = 0

for char in special_characters:
    special_count += url.count(char)

print("Special Characters:", special_count)

if special_count > 5:
    print("Special Characters: WARNING ⚠️")
    risk_score += 10
else:
    print("Special Characters: Normal ✅")

# Domain analysis
domain = parsed_url.hostname

print("\n--- DOMAIN ANALYSIS ---")

# Domain length
domain_length = len(domain)

print("Domain Length:", domain_length)

if domain_length > 30:
    print("Domain Length: WARNING ⚠️")
    risk_score += 10
else:
    print("Domain Length: Normal ✅")

# Count digits
digit_count = 0

for char in domain:
    if char.isdigit():
        digit_count += 1

print("Digits in Domain:", digit_count)

if digit_count > 5:
    print("Domain Digits: WARNING ⚠️")
    risk_score += 10
else:
    print("Domain Digits: Normal ✅")

# Count hyphens
hyphen_count = domain.count("-")

print("Hyphens in Domain:", hyphen_count)

if hyphen_count > 2:
    print("Hyphens: WARNING ⚠️")
    risk_score += 5
else:
    print("Hyphens: Normal ✅")

# Limit score to 100
if risk_score > 100:
    risk_score = 100

# Final verdict
if risk_score <= 30:
    verdict = "SAFE"
elif risk_score <= 60:
    verdict = "SUSPICIOUS"
else:
    verdict = "HIGH RISK"

print("\nRisk Score:", risk_score, "/100")
print("Verdict:", verdict)

# -----------------------------------------
# SAVE RESULTS USING PANDAS
# -----------------------------------------

data = {
    "URL": [url],
    "Protocol": [parsed_url.scheme],
    "Domain": [domain],
    "URL Length": [url_length],
    "Domain Length": [domain_length],
    "Risk Score": [risk_score],
    "Verdict": [verdict]
}

df = pd.DataFrame(data)

# Save results without overwriting previous results
file_name = "url_analysis_results.csv"

file_exists = os.path.exists(file_name)

df.to_csv(
    file_name,
    mode="a",
    header=not file_exists,
    index=False
)

print("\n✅ Analysis saved to url_analysis_results.csv")

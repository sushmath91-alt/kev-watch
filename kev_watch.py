from datetime import date, datetime
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"


def load_watchlist(filepath="stack.txt"):
    with open(filepath, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def fetch_kev_catalog():
    response = requests.get(KEV_URL, timeout=15)
    response.raise_for_status()
    return response.json()


def fetch_epss_scores(cve_ids):
    """Fetch EPSS probability & percentile for a list of CVEs in chunks."""
    scores = {}
    chunk_size = 50  # Keep query string well below FIRST's 2000-char URL limit
    for i in range(0, len(cve_ids), chunk_size):
        batch = ",".join(cve_ids[i : i + chunk_size])
        response = requests.get(EPSS_URL, params={"cve": batch}, timeout=15)
        response.raise_for_status()
        for row in response.json().get("data", []):
            scores[row["cve"]] = {
                "epss": float(row.get("epss", 0.0)),
                "percentile": float(row.get("percentile", 0.0)),
            }
    return scores


def evaluate_priority(vuln, epss_info, today):
    due_str = vuln.get("dueDate", "")
    due_date = datetime.strptime(due_str, "%Y-%m-%d").date()
    days_left = (due_date - today).days

    ransomware = vuln.get("knownRansomwareCampaignUse") == "Known"
    epss_prob = epss_info.get("epss", 0.0)

    if days_left < 0:
        sla_label = f"OVERDUE ({abs(days_left)}d)"
    elif days_left == 0:
        sla_label = "DUE TODAY"
    else:
        sla_label = f"{days_left}d left"

    if days_left <= 3 or ransomware or epss_prob >= 0.50:
        tier = "P1 - PATCH TODAY"
        rank = 1
    elif days_left <= 7 or epss_prob >= 0.10:
        tier = "P2 - THIS WEEK"
        rank = 2
    else:
        tier = "P3 - SCHEDULED"
        rank = 3

    return {
        "rank": rank,
        "tier": tier,
        "sla": sla_label,
        "days_left": days_left,
        "ransomware": ransomware,
        "epss": epss_prob,
        "percentile": epss_info.get("percentile", 0.0),
    }


def main():
    watchlist = load_watchlist()
    today = date.today()
    print(f"Checking CISA KEV + FIRST EPSS for {len(watchlist)} stack items ({today})...\n")

    catalog = fetch_kev_catalog()
    matches = []
    for vuln in catalog.get("vulnerabilities", []):
        haystack = f"{vuln.get('vendorProject', '')} {vuln.get('product', '')}".lower()
        if any(item.lower() in haystack for item in watchlist):
            matches.append(vuln)

    # Pull recent 40 watchlist matches to keep runtime fast (~1-2 seconds)
    matches.sort(key=lambda x: x.get("dateAdded", ""), reverse=True)
    recent_matches = matches[:40]

    cve_ids = [v["cveID"] for v in recent_matches]
    epss_map = fetch_epss_scores(cve_ids)

    enriched = []
    for vuln in recent_matches:
        meta = evaluate_priority(vuln, epss_map.get(vuln["cveID"], {}), today)
        enriched.append((meta, vuln))

    # Sort by urgency tier first, then highest EPSS score
    enriched.sort(key=lambda item: (item[0]["rank"], -item[0]["epss"]))

    for meta, vuln in enriched[:12]:
        rw_tag = " | RANSOMWARE" if meta["ransomware"] else ""
        epss_pct = f"{meta['epss'] * 100:.1f}%"
        perc_pct = f"{meta['percentile'] * 100:.0f}th"
        print(f"[{meta['tier']}] {vuln['cveID']} | {vuln['vendorProject']} - {vuln['product']}")
        print(f"  SLA: {meta['sla']} (Due {vuln['dueDate']}) | EPSS: {epss_pct} ({perc_pct} pct){rw_tag}")
        print(f"  {vuln['vulnerabilityName']}\n")


if __name__ == "__main__":
    main()

# Automated OSINT Tool

A modular Python tool that takes a target (domain, IP, email or username),
queries public sources in parallel and produces JSON and HTML reports.

> **Use responsibly.** Only run this against targets you own or have explicit
> permission to assess. It uses publicly available data and respects API terms,
> but you are responsible for how you use it.

## Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # optional: add API keys
```

## Usage

```bash
python main.py example.com                      # domain: whois, dns, subdomains, web, IP
python main.py 8.8.8.8                          # IP: geolocation, rDNS, ports
python main.py someone@example.com              # email: validation, gravatar, breaches
python main.py johndoe --type username          # username across ~20 sites
python main.py example.com -m domain,web        # pick modules
python main.py example.com -f json              # JSON only
```

Reports are written to `reports/<target>_<timestamp>.{json,html}`.

## Modules

| Module | Data | Source | Key needed |
|---|---|---|---|
| domain | WHOIS, DNS, SPF/DMARC, subdomains | python-whois, dnspython, crt.sh | no |
| ip | Geo/ASN, reverse DNS, ports/CVEs | ipwho.is, Shodan InternetDB, Shodan API | optional |
| email | Validity, MX, disposable, Gravatar, breaches | email-validator, HIBP, Hunter | optional |
| username | Profile presence on ~20 sites | direct HTTP checks | no |
| web | Headers, tech stack, robots.txt, Wayback | requests, BeautifulSoup, archive.org | no |

## Adding a module

1. Create `modules/mymodule.py` with a `run(target) -> dict` function.
2. Register it in `modules/__init__.py` (`MODULES` and `TARGET_MODULES`).
3. It will run in parallel automatically and show up in the report.

## Project layout

```
osint-tool/
├── main.py            CLI, parallel execution, console summary
├── config.py          settings and API keys (.env)
├── utils.py           HTTP session, target detection, safe_run
├── reporter.py        JSON + HTML report generation
├── modules/
│   ├── domain.py
│   ├── ip.py
│   ├── email_osint.py
│   ├── username.py
│   └── web.py
├── requirements.txt
└── .env.example
```

## Known limitations

- Username checks can give false positives/negatives; sites change their behaviour
  and some block bots (reported as "unknown").
- crt.sh is occasionally slow or unavailable; the tool reports the error and continues.
- HIBP requires a paid API key.

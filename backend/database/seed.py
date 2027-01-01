"""
Seed data module for Brand Catalog, Authoritative Domains, and Threat Intelligence Cache.
Covers 60 top targets across Banking, Shipping, Tech, Antivirus/Invoices, and Social Media.
"""

from datetime import datetime, timezone, timedelta
from sqlalchemy.orm import Session
from backend.database.models import BrandModel, BrandDomainModel, ThreatIntelCacheModel

COMPREHENSIVE_BRANDS = [
    # Shipping & Logistics (Extremely common in SMS smishing)
    {
        "name": "USPS",
        "category": "Postal & Logistics",
        "website": "https://www.usps.com",
        "domains": ["usps.com", "tools.usps.com", "postcalc.usps.com"]
    },
    {
        "name": "UPS",
        "category": "Logistics & Courier",
        "website": "https://www.ups.com",
        "domains": ["ups.com", "pkg.ups.com"]
    },
    {
        "name": "FedEx",
        "category": "Logistics & Courier",
        "website": "https://www.fedex.com",
        "domains": ["fedex.com", "fedex.co.uk", "tracking.fedex.com"]
    },
    {
        "name": "DHL",
        "category": "Logistics & Courier",
        "website": "https://www.dhl.com",
        "domains": ["dhl.com", "dhl-parcel.com", "mydhl.express.dhl", "dhl.de", "dhl.co.uk"]
    },
    {
        "name": "Royal Mail",
        "category": "Postal & Logistics",
        "website": "https://www.royalmail.com",
        "domains": ["royalmail.com", "royalmail.co.uk"]
    },
    
    # Financial Services & Digital Payments
    {
        "name": "PayPal",
        "category": "Financial Services",
        "website": "https://www.paypal.com",
        "domains": ["paypal.com", "paypal-communication.com", "paypal.me"]
    },
    {
        "name": "Chase Bank",
        "category": "Banking & Finance",
        "website": "https://www.chase.com",
        "domains": ["chase.com", "jpmorganchase.com", "chasepaymentech.com"]
    },
    {
        "name": "Bank of America",
        "category": "Banking & Finance",
        "website": "https://www.bankofamerica.com",
        "domains": ["bankofamerica.com", "bofa.com"]
    },
    {
        "name": "Wells Fargo",
        "category": "Banking & Finance",
        "website": "https://www.wellsfargo.com",
        "domains": ["wellsfargo.com"]
    },
    {
        "name": "Citibank",
        "category": "Banking & Finance",
        "website": "https://www.citi.com",
        "domains": ["citi.com", "citibank.com"]
    },
    {
        "name": "Capital One",
        "category": "Banking & Finance",
        "website": "https://www.capitalone.com",
        "domains": ["capitalone.com"]
    },
    {
        "name": "Venmo",
        "category": "Digital Payments",
        "website": "https://www.venmo.com",
        "domains": ["venmo.com"]
    },
    {
        "name": "Cash App",
        "category": "Digital Payments",
        "website": "https://cash.app",
        "domains": ["cash.app"]
    },
    {
        "name": "Zelle",
        "category": "Digital Payments",
        "website": "https://www.zellepay.com",
        "domains": ["zellepay.com"]
    },

    # Tech Support / Fake Invoice Scams (Geek Squad, Norton, McAfee)
    {
        "name": "Geek Squad",
        "category": "Tech Support / Retail",
        "website": "https://www.bestbuy.com/site/geek-squad",
        "domains": ["bestbuy.com", "geeksquad.com"]
    },
    {
        "name": "Norton LifeLock",
        "category": "Cybersecurity / Antivirus",
        "website": "https://us.norton.com",
        "domains": ["norton.com", "lifelock.com", "symantec.com"]
    },
    {
        "name": "McAfee",
        "category": "Cybersecurity / Antivirus",
        "website": "https://www.mcafee.com",
        "domains": ["mcafee.com"]
    },

    # Technology & Cloud Giants
    {
        "name": "Microsoft",
        "category": "Technology & Cloud",
        "website": "https://www.microsoft.com",
        "domains": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "onedrive.com", "azure.com", "bing.com", "aka.ms"]
    },
    {
        "name": "Apple",
        "category": "Consumer Tech",
        "website": "https://www.apple.com",
        "domains": ["apple.com", "icloud.com", "appleid.apple.com", "me.com", "apple.com.cn", "apple.co", "itunes.com"]
    },
    {
        "name": "Google",
        "category": "Technology & Search",
        "website": "https://www.google.com",
        "domains": ["google.com", "accounts.google.com", "gmail.com", "youtube.com", "google.co.uk", "youtu.be", "g.co", "maps.app.goo.gl", "photos.app.goo.gl", "google.co.th", "google.co.jp", "google.co.in", "google.co.kr", "google.co.id", "google.com.sg", "google.com.my", "google.com.hk", "google.com.tw", "google.com.vn", "google.com.ph", "google.com.mm", "google.com.kh", "google.com.au", "google.com.br", "google.com.mx", "google.ca", "google.de", "google.fr", "google.es", "google.it", "google.nl"]
    },
    {
        "name": "Amazon",
        "category": "E-Commerce & Cloud",
        "website": "https://www.amazon.com",
        "domains": ["amazon.com", "primevideo.com", "amazon.co.uk", "amazon.de", "aws.amazon.com", "amazon.co.jp", "amazon.fr", "amazon.es", "amazon.it", "amazon.nl", "amazon.ca", "amazon.in", "amazon.sg", "amazon.cn", "amazon.com.au", "amazon.com.br", "amazon.com.mx", "amzn.to"]
    },
    
    # Streaming & Entertainment
    {
        "name": "Netflix",
        "category": "Entertainment / Streaming",
        "website": "https://www.netflix.com",
        "domains": ["netflix.com", "help.netflix.com"]
    },
    {
        "name": "Spotify",
        "category": "Music & Audio",
        "website": "https://www.spotify.com",
        "domains": ["spotify.com", "spotify.link"]
    },
    {
        "name": "Disney+",
        "category": "Entertainment / Streaming",
        "website": "https://www.disneyplus.com",
        "domains": ["disneyplus.com", "disney.com"]
    },
    {
        "name": "Steam",
        "category": "Gaming",
        "website": "https://store.steampowered.com",
        "domains": ["steampowered.com", "steamcommunity.com", "s.team"]
    },

    # Social Media & Messaging
    {
        "name": "Meta / Facebook",
        "category": "Social Media",
        "website": "https://www.facebook.com",
        "domains": ["facebook.com", "meta.com", "instagram.com", "fb.com", "messenger.com", "fb.me", "m.me", "threads.net", "threads.com"]
    },
    {
        "name": "WhatsApp",
        "category": "Messaging",
        "website": "https://www.whatsapp.com",
        "domains": ["whatsapp.com", "wa.me"]
    },
    {
        "name": "Telegram",
        "category": "Messaging",
        "website": "https://telegram.org",
        "domains": ["telegram.org", "t.me"]
    },
    {
        "name": "Twitter / X",
        "category": "Social Media",
        "website": "https://x.com",
        "domains": ["x.com", "twitter.com", "t.co"]
    },
    {
        "name": "LinkedIn",
        "category": "Professional Network",
        "website": "https://www.linkedin.com",
        "domains": ["linkedin.com"]
    },

    # Crypto Exchanges & Wallets
    {
        "name": "Binance",
        "category": "Cryptocurrency",
        "website": "https://www.binance.com",
        "domains": ["binance.com", "binance.us"]
    },
    {
        "name": "Coinbase",
        "category": "Cryptocurrency",
        "website": "https://www.coinbase.com",
        "domains": ["coinbase.com"]
    },
    {
        "name": "MetaMask",
        "category": "Cryptocurrency Wallet",
        "website": "https://metamask.io",
        "domains": ["metamask.io"]
    },

    # Thai Banking & Financial Services
    {
        "name": "Kasikornbank / KBank (กสิกรไทย)",
        "category": "Thai Banking & Finance",
        "website": "https://www.kasikornbank.com",
        "domains": ["kasikornbank.com", "kbank.com"]
    },
    {
        "name": "Siam Commercial Bank / SCB (ไทยพาณิชย์)",
        "category": "Thai Banking & Finance",
        "website": "https://www.scb.co.th",
        "domains": ["scb.co.th", "scbeasy.com"]
    },
    {
        "name": "Krungthai Bank / KTB (กรุงไทย)",
        "category": "Thai Banking & Finance",
        "website": "https://krungthai.com",
        "domains": ["krungthai.com"]
    },
    {
        "name": "Bangkok Bank / BBL (กรุงเทพ)",
        "category": "Thai Banking & Finance",
        "website": "https://www.bangkokbank.com",
        "domains": ["bangkokbank.com"]
    },
    {
        "name": "Krungsri / BAY (กรุงศรี)",
        "category": "Thai Banking & Finance",
        "website": "https://www.krungsri.com",
        "domains": ["krungsri.com"]
    },
    {
        "name": "TrueMoney Wallet (ทรูมันนี่)",
        "category": "Thai Digital Payments",
        "website": "https://www.truemoney.com",
        "domains": ["truemoney.com"]
    },

    # Thai Postal & Logistics
    {
        "name": "Thailand Post (ไปรษณีย์ไทย)",
        "category": "Thai Postal & Logistics",
        "website": "https://www.thailandpost.co.th",
        "domains": ["thailandpost.co.th", "track.thailandpost.co.th"]
    },
    {
        "name": "Flash Express",
        "category": "Thai Logistics & Courier",
        "website": "https://www.flashexpress.co.th",
        "domains": ["flashexpress.co.th", "flashexpress.com"]
    },
    {
        "name": "Kerry Express Thailand",
        "category": "Thai Logistics & Courier",
        "website": "https://th.kerryexpress.com",
        "domains": ["kerryexpress.com", "th.kerryexpress.com"]
    },
    {
        "name": "J&T Express Thailand",
        "category": "Thai Logistics & Courier",
        "website": "https://www.jtexpress.co.th",
        "domains": ["jtexpress.co.th"]
    },

    # Thai Telco & Digital Services
    {
        "name": "AIS (เอไอเอส)",
        "category": "Thai Telecommunications",
        "website": "https://www.ais.th",
        "domains": ["ais.th", "ais.co.th"]
    },
    {
        "name": "True / Dtac (ดีแทค)",
        "category": "Thai Telecommunications",
        "website": "https://www.true.th",
        "domains": ["true.th", "dtac.co.th"]
    },
    {
        "name": "LINE Thailand",
        "category": "Messaging & Social",
        "website": "https://line.me",
        "domains": ["line.me", "lin.ee"]
    },
    {
        "name": "Revenue Department Thailand (กรมสรรพากร)",
        "category": "Thai Government Agency",
        "website": "https://www.rd.go.th",
        "domains": ["rd.go.th"]
    },
    {
        "name": "Shopee Thailand",
        "category": "E-Commerce",
        "website": "https://shopee.co.th",
        "domains": ["shopee.co.th", "shopee.com", "shopee.sg", "shopee.com.my", "shopee.ph", "shopee.vn", "shopee.co.id", "shopee.tw"]
    },
    {
        "name": "Lazada Thailand",
        "category": "E-Commerce",
        "website": "https://www.lazada.co.th",
        "domains": ["lazada.co.th", "lazada.com", "lazada.sg", "lazada.com.my", "lazada.com.ph", "lazada.vn", "lazada.co.id"]
    },
    {
        "name": "TikTok Shop",
        "category": "E-Commerce & Social",
        "website": "https://www.tiktok.com",
        "domains": ["tiktok.com"]
    },
    {
        "name": "Royal Thai Police (สำนักงานตำรวจแห่งชาติ)",
        "category": "Thai Government Agency",
        "website": "https://www.royalthaipolice.go.th",
        "domains": ["royalthaipolice.go.th", "police.go.th", "thaipoliceonline.com", "thaipoliceonline.go.th"]
    },
    {
        "name": "Department of Special Investigation / DSI (กรมสอบสวนคดีพิเศษ)",
        "category": "Thai Government Agency",
        "website": "https://www.dsi.go.th",
        "domains": ["dsi.go.th"]
    },
    {
        "name": "Department of Lands (กรมที่ดิน)",
        "category": "Thai Government Agency",
        "website": "https://www.dol.go.th",
        "domains": ["dol.go.th"]
    },
    {
        "name": "Social Security Office (สำนักงานประกันสังคม)",
        "category": "Thai Government Agency",
        "website": "https://www.sso.go.th",
        "domains": ["sso.go.th"]
    },
    {
        "name": "Provincial Electricity Authority / PEA (การไฟฟ้าส่วนภูมิภาค)",
        "category": "Thai State Enterprise",
        "website": "https://www.pea.co.th",
        "domains": ["pea.co.th"]
    },
    {
        "name": "Government Savings Bank / GSB (ธนาคารออมสิน)",
        "category": "Thai Banking & Finance",
        "website": "https://www.gsb.or.th",
        "domains": ["gsb.or.th"]
    },
    {
        "name": "TTB Bank (ทีเอ็มบีธนชาต)",
        "category": "Thai Banking & Finance",
        "website": "https://www.ttbbank.com",
        "domains": ["ttbbank.com"]
    },
    {
        "name": "BAAC (ธนาคารเพื่อการเกษตรและสหกรณ์การเกษตร / ธ.ก.ส.)",
        "category": "Thai Banking & Finance",
        "website": "https://www.baac.or.th",
        "domains": ["baac.or.th"]
    },
    {
        "name": "Bitkub",
        "category": "Cryptocurrency Exchange",
        "website": "https://www.bitkub.com",
        "domains": ["bitkub.com"]
    },
    {
        "name": "Trust Wallet",
        "category": "Cryptocurrency Wallet",
        "website": "https://trustwallet.com",
        "domains": ["trustwallet.com"]
    }
]

# Invented demonstration entries. They do not come from a live or third-party threat feed.
KNOWN_MALICIOUS_DOMAINS = [
    {"domain": "secure-bank-verification.xyz", "provider": "Tellbait demo list", "score": 95},
    {"domain": "netflix-payment-update.xyz", "provider": "Tellbait demo list", "score": 98},
    {"domain": "paypal-security-login.xyz", "provider": "Tellbait demo list", "score": 99},
    {"domain": "secure-paypal-login.xyz", "provider": "Tellbait demo list", "score": 99},
    {"domain": "microsoft-security-login.xyz", "provider": "Tellbait demo list", "score": 96},
    {"domain": "dhl-tracking-parcel.xyz", "provider": "Tellbait demo list", "score": 90},
    {"domain": "bank-login-secure.xyz", "provider": "Tellbait demo list", "score": 95},
    {"domain": "appleid-verify-alert.com", "provider": "Tellbait demo list", "score": 97},
    {"domain": "usps-redelivery-tracking.xyz", "provider": "Tellbait demo list", "score": 98},
    {"domain": "chase-account-verify.info", "provider": "Tellbait demo list", "score": 99},
    {"domain": "geeksquad-billing-cancel.com", "provider": "Tellbait demo list", "score": 95},
    {"domain": "norton-subscription-refund.xyz", "provider": "Tellbait demo list", "score": 96},
    {"domain": "kbank-verify-security.cc", "provider": "Tellbait demo list", "score": 99},
    {"domain": "scb-easy-update.top", "provider": "Tellbait demo list", "score": 99},
    {"domain": "thailandpost-track-fee.top", "provider": "Tellbait demo list", "score": 99},
    {"domain": "flashexpress-claim.xyz", "provider": "Tellbait demo list", "score": 98}
]

def seed_brand_catalog(db: Session):
    """
    Adds missing brands and brings the official domains of existing ones up to date. Runs at every start:
    the link analyzer reads the list above directly, so a database written by an older version would
    otherwise disagree with it and report a newly added official site as an imitation.
    """
    existing_brands = {b.brand_name: b for b in db.query(BrandModel).all()}

    for brand_data in COMPREHENSIVE_BRANDS:
        existing = existing_brands.get(brand_data["name"])
        if existing:
            wanted = [dom.lower() for dom in brand_data["domains"]]
            if sorted(d.domain_pattern for d in existing.domains) != sorted(wanted):
                existing.domains = [
                    BrandDomainModel(domain_pattern=dom, is_primary=(idx == 0)) for idx, dom in enumerate(wanted)
                ]
        else:
            brand = BrandModel(
                brand_name=brand_data["name"],
                category=brand_data["category"],
                official_website=brand_data["website"],
                is_active=True
            )
            db.add(brand)
            db.flush()
            
            for idx, dom in enumerate(brand_data["domains"]):
                domain_entry = BrandDomainModel(
                    brand_id=brand.brand_id,
                    domain_pattern=dom.lower(),
                    is_primary=(idx == 0)
                )
                db.add(domain_entry)

    db.commit()

def seed_malicious_domains(db: Session):
    """
    Writes the built-in domain list. Runs at every start: entries expire, so a database that was filled
    only once would stop recognising them, and would keep the entries of an older version.
    """
    now = datetime.now(timezone.utc)
    for threat in KNOWN_MALICIOUS_DOMAINS:
        cache_entry = ThreatIntelCacheModel(
            domain_or_url=threat["domain"],
            threat_provider=threat["provider"],
            reputation_status="MALICIOUS",
            threat_score=threat["score"],
            raw_payload={"threat_type": "SOCIAL_ENGINEERING", "platform": "ANY_PLATFORM"},
            queried_at=now,
            expires_at=now + timedelta(days=60)
        )
        db.merge(cache_entry)
        
    db.commit()

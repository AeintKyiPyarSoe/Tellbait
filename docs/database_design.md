# Database Architecture & Data Design
## Tellbait: Multimodal Scam & Phishing Detection Platform

**Document Version:** 1.2  
**Implemented RDBMS:** SQLite 3 (local file `sdcv.db`, via SQLAlchemy). The PostgreSQL DDL in Section 3 is a reference design for a possible multi-user deployment and is **not** what the application runs.  
**Status:** Approved  
**Date:** December 2026  

> **As-built note (v1.3, December 2026):** the delivered application is a local single-user program. It uses **one SQLite file** and a **local `storage/` folder**. Redis, S3 / object storage and PostgreSQL shown in the diagrams below are *not* part of the implementation; threat-list entries are kept in the `threat_intel_cache` table. Section 7 lists the exact differences between this design and the SQLAlchemy models in `backend/database/models.py`.  

---

## 1. Data Architecture Strategy

The data architecture for **Tellbait** is engineered with two non-negotiable core pillars: **high-throughput real-time inference** and **strict Privacy-by-Design (GDPR / PDPA compliance)**.

```mermaid
graph TD
    Client[Client Browser / Mobile Viewport] -->|Upload Screenshot| APIGateway[FastAPI Application Gateway]
    
    subgraph "Ephemeral Storage Tier"
        APIGateway -->|Write Temp Raw Image| S3Storage[Encrypted Object Storage / Local Temp<br/>30-Minute Auto-Purge TTL]
        APIGateway -->|Generate Annotated Overlay| S3Storage
    end

    subgraph "In-Memory Speed Tier"
        APIGateway <-->|Fast Cache & Rate Limit| RedisCache[(Redis 7.x In-Memory Cache<br/>Threat Feeds, Session Tokens, Latency Cache)]
    end

    subgraph "Relational Persistence Tier"
        APIGateway -->|Structured Metadata & Logs| PostgresDB[(PostgreSQL 15+ Database)]
        PostgresDB --> ScansTable[scans & scan_images]
        PostgresDB --> CVTable[detected_objects & ocr_extractions]
        PostgresDB --> RiskTable[risk_assessments & risk_indicators]
        PostgresDB --> BrandTable[brand_catalog & brand_domains]
        PostgresDB --> FeedbackTable[user_feedback & survey_responses]
    end

    CronWorker[Automated Maintenance Daemon] -->|Every 5 Min: Delete Expired Images| S3Storage
    CronWorker -->|Delete Scan Records > 24 Hours| PostgresDB
```

### 1.1 Storage Tiering
1. **Relational Database (PostgreSQL 15+):** Persists structured scan metadata, normalized detection outputs (bounding boxes, extracted domains, fired heuristic rules), brand catalogs, and anonymized user feedback.
2. **In-Memory Cache (Redis 7.x):** Provides sub-millisecond lookup for domain threat intelligence caching (TTL: 3600 seconds) and client rate limiting.
3. **Ephemeral Blob Storage (Encrypted S3 or Local File Vault):** Stores raw and annotated screenshot images. Strict TTL rules ensure every image file is permanently deleted within 30 minutes unless explicit user consent is provided for research benchmarking.

### 1.2 Privacy-by-Design Principles
- **No Unconsented Long-Term Image Storage:** Screenshots are processed in memory or ephemeral cache, converted into non-reversible mathematical representations (bounding coordinates, domain names, risk scores), and purged.
- **PII Scrubbing:** Text extracted via OCR passes through regex scrubbing routines (masking payment card numbers, Thai national IDs, and password / PIN / OTP values; phone numbers and e-mail addresses are kept) before write operations occur in `ocr_extractions`.
- **IP Anonymization:** Client IP addresses are hashed using SHA-256 with a daily rotating salt before storage, preventing individual tracking.

---

## 2. Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    SESSIONS ||--o{ SCANS : initiates
    SCANS ||--o| SCAN_IMAGES : contains
    SCANS ||--o{ DETECTED_OBJECTS : identifies
    SCANS ||--|| OCR_EXTRACTIONS : extracts
    SCANS ||--o{ DETECTED_URLS : contains
    SCANS ||--|| RISK_ASSESSMENTS : evaluates
    SCANS ||--o{ USER_FEEDBACK : receives
    
    RISK_ASSESSMENTS ||--o{ RISK_INDICATORS : details
    RISK_ASSESSMENTS ||--o{ REMEDIATION_ACTIONS : prescribes
    
    BRAND_CATALOG ||--o{ BRAND_DOMAINS : owns
    BRAND_CATALOG ||--o{ DETECTED_OBJECTS : matches
    
    DETECTED_URLS ||--o| THREAT_INTEL_CACHE : references

    SESSIONS {
        uuid session_id PK
        string ip_hash
        string user_agent
        timestamp created_at
        timestamp last_active_at
    }

    SCANS {
        uuid scan_id PK
        uuid session_id FK
        string file_sha256
        string mime_type "image/png, image/jpeg, image/webp, text/plain"
        integer file_size_bytes
        string processing_status
        float total_latency_ms
        timestamp created_at
    }

    SCAN_IMAGES {
        uuid image_id PK
        uuid scan_id FK
        integer width_px
        integer height_px
        string storage_uri
        string annotated_uri
        timestamp expires_at
        boolean is_purged
    }

    BRAND_CATALOG {
        integer brand_id PK
        string brand_name
        string category
        string official_website
        boolean is_active
        timestamp created_at
    }

    BRAND_DOMAINS {
        integer domain_id PK
        integer brand_id FK
        string domain_pattern
        boolean is_primary
    }

    DETECTED_OBJECTS {
        uuid object_id PK
        uuid scan_id FK
        string object_class
        float confidence
        float box_xmin
        float box_ymin
        float box_xmax
        float box_ymax
        integer matched_brand_id FK
    }

    OCR_EXTRACTIONS {
        uuid extraction_id PK
        uuid scan_id FK
        text raw_text_sanitized
        integer word_count
        float avg_confidence
        jsonb token_coordinates
        jsonb line_coordinates
        timestamp created_at
    }

    DETECTED_URLS {
        uuid url_id PK
        uuid scan_id FK
        text full_url
        string scheme
        string root_domain
        string public_suffix
        boolean is_homoglyph
        boolean is_ip_host
        integer subdomain_depth
        string source_type
        string threat_status
    }

    THREAT_INTEL_CACHE {
        string domain_or_url PK
        string threat_provider
        string reputation_status
        integer threat_score
        timestamp queried_at
        timestamp expires_at
    }

    RISK_ASSESSMENTS {
        uuid assessment_id PK
        uuid scan_id FK
        integer composite_risk_score
        string severity_tier
        string primary_category
        text executive_summary
        integer text_phishing_score
        boolean threat_override_applied
        timestamp evaluated_at
    }

    RISK_INDICATORS {
        uuid indicator_id PK
        uuid assessment_id FK
        string indicator_code
        string category
        integer weight_applied
        string title
        text layman_explanation
        float box_xmin
        float box_ymin
        float box_xmax
        float box_ymax
    }

    REMEDIATION_ACTIONS {
        uuid action_id PK
        uuid assessment_id FK
        integer priority_rank
        string action_type
        text instruction_text
    }

    USER_FEEDBACK {
        uuid feedback_id PK
        uuid scan_id FK
        boolean is_helpful
        integer perceived_accuracy_rating
        integer clarity_rating
        text user_comment
        timestamp submitted_at
    }
```

---

## 3. Physical Schema Definition (PostgreSQL DDL)

```sql
-- ============================================================================
-- Scam Detection System Using Computer Vision (SD-CV)
-- Target: PostgreSQL 15+
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Anonymous User Sessions
CREATE TABLE sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip_hash VARCHAR(64) NOT NULL,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_sessions_ip_hash ON sessions(ip_hash);
CREATE INDEX idx_sessions_last_active ON sessions(last_active_at);

-- 2. Core Scans Table
CREATE TABLE scans (
    scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID REFERENCES sessions(session_id) ON DELETE SET NULL,
    file_sha256 VARCHAR(64) NOT NULL,
    mime_type VARCHAR(32) NOT NULL CHECK (mime_type IN ('image/png', 'image/jpeg', 'image/webp')),
    file_size_bytes INTEGER NOT NULL CHECK (file_size_bytes > 0 AND file_size_bytes <= 15728640),
    processing_status VARCHAR(20) NOT NULL DEFAULT 'PENDING' 
        CHECK (processing_status IN ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')),
    total_latency_ms REAL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_scans_file_sha256 ON scans(file_sha256);
CREATE INDEX idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX idx_scans_status ON scans(processing_status);

-- 3. Ephemeral Image Artifacts
CREATE TABLE scan_images (
    image_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(scan_id) ON DELETE CASCADE,
    width_px INTEGER NOT NULL,
    height_px INTEGER NOT NULL,
    storage_uri VARCHAR(512) NOT NULL,
    annotated_uri VARCHAR(512),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (CURRENT_TIMESTAMP + INTERVAL '30 minutes'),
    is_purged BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_scan_images_purge ON scan_images(is_purged, expires_at);

-- 4. Authoritative Brand Catalog
CREATE TABLE brand_catalog (
    brand_id SERIAL PRIMARY KEY,
    brand_name VARCHAR(100) NOT NULL UNIQUE,
    category VARCHAR(50) NOT NULL,
    official_website VARCHAR(255) NOT NULL,
    logo_signature_vector JSONB,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_brand_catalog_name ON brand_catalog(brand_name);

-- 5. Brand Official Domains Whitelist
CREATE TABLE brand_domains (
    domain_id SERIAL PRIMARY KEY,
    brand_id INTEGER NOT NULL REFERENCES brand_catalog(brand_id) ON DELETE CASCADE,
    domain_pattern VARCHAR(255) NOT NULL,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT uq_brand_domain UNIQUE (brand_id, domain_pattern)
);

CREATE INDEX idx_brand_domains_pattern ON brand_domains(domain_pattern);

-- 6. Computer Vision Detections
CREATE TABLE detected_objects (
    object_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    object_class VARCHAR(50) NOT NULL,
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    box_xmin REAL NOT NULL,
    box_ymin REAL NOT NULL,
    box_xmax REAL NOT NULL,
    box_ymax REAL NOT NULL,
    matched_brand_id INTEGER REFERENCES brand_catalog(brand_id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_detected_objects_scan ON detected_objects(scan_id);
CREATE INDEX idx_detected_objects_class ON detected_objects(object_class);

-- 7. OCR Extracted Text & Geometry
CREATE TABLE ocr_extractions (
    extraction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(scan_id) ON DELETE CASCADE,
    raw_text_sanitized TEXT NOT NULL,
    word_count INTEGER NOT NULL DEFAULT 0,
    avg_confidence REAL NOT NULL,
    token_coordinates JSONB NOT NULL DEFAULT '[]'::jsonb,   -- PII-masked word tokens with boxes
    line_coordinates JSONB NOT NULL DEFAULT '[]'::jsonb,    -- PII-masked text lines with boxes
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_ocr_extractions_scan ON ocr_extractions(scan_id);

-- 8. Detected URLs (from Text & QR codes)
CREATE TABLE detected_urls (
    url_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    full_url TEXT NOT NULL,
    scheme VARCHAR(16),
    root_domain VARCHAR(255) NOT NULL,
    public_suffix VARCHAR(64),
    is_homoglyph BOOLEAN NOT NULL DEFAULT FALSE,
    is_ip_host BOOLEAN NOT NULL DEFAULT FALSE,
    subdomain_depth INTEGER NOT NULL DEFAULT 0,
    source_type VARCHAR(20) NOT NULL CHECK (source_type IN ('OCR_TEXT', 'QR_CODE')),
    threat_status VARCHAR(20) NOT NULL DEFAULT 'CLEAN' CHECK (threat_status IN ('CLEAN', 'SUSPICIOUS', 'MALICIOUS')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_detected_urls_scan ON detected_urls(scan_id);
CREATE INDEX idx_detected_urls_domain ON detected_urls(root_domain);

-- 9. Threat Intelligence Cache Table (Shared across scans)
CREATE TABLE threat_intel_cache (
    domain_or_url VARCHAR(512) PRIMARY KEY,
    threat_provider VARCHAR(50) NOT NULL,
    reputation_status VARCHAR(30) NOT NULL CHECK (reputation_status IN ('CLEAN', 'SUSPICIOUS', 'MALICIOUS', 'UNKNOWN')),
    threat_score INTEGER NOT NULL DEFAULT 0,
    raw_payload JSONB,
    queried_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (CURRENT_TIMESTAMP + INTERVAL '1 hour')
);

CREATE INDEX idx_threat_intel_expires ON threat_intel_cache(expires_at);

-- 10. Scam Risk Assessments
CREATE TABLE risk_assessments (
    assessment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(scan_id) ON DELETE CASCADE,
    composite_risk_score INTEGER NOT NULL CHECK (composite_risk_score >= 0 AND composite_risk_score <= 100),
    severity_tier VARCHAR(20) NOT NULL CHECK (severity_tier IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    primary_category VARCHAR(120) NOT NULL,
    executive_summary TEXT NOT NULL,
    text_phishing_score INTEGER NOT NULL DEFAULT 0 CHECK (text_phishing_score BETWEEN 0 AND 100),
    threat_override_applied BOOLEAN NOT NULL DEFAULT FALSE,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_risk_assessments_scan ON risk_assessments(scan_id);
CREATE INDEX idx_risk_assessments_tier ON risk_assessments(severity_tier);

-- 11. Granular Triggered Risk Indicators
CREATE TABLE risk_indicators (
    indicator_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id UUID NOT NULL REFERENCES risk_assessments(assessment_id) ON DELETE CASCADE,
    indicator_code VARCHAR(50) NOT NULL,
    category VARCHAR(120) NOT NULL,
    weight_applied INTEGER NOT NULL,
    title VARCHAR(150) NOT NULL,
    layman_explanation TEXT NOT NULL,
    box_xmin REAL,
    box_ymin REAL,
    box_xmax REAL,
    box_ymax REAL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_risk_indicators_assessment ON risk_indicators(assessment_id);

-- 12. Remediation Actions Prescribed
CREATE TABLE remediation_actions (
    action_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id UUID NOT NULL REFERENCES risk_assessments(assessment_id) ON DELETE CASCADE,
    priority_rank INTEGER NOT NULL,
    action_type VARCHAR(50) NOT NULL,
    instruction_text TEXT NOT NULL
);

CREATE INDEX idx_remediation_assessment ON remediation_actions(assessment_id);

-- 13. User Feedback & Survey Responses
CREATE TABLE user_feedback (
    feedback_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    is_helpful BOOLEAN NOT NULL,
    perceived_accuracy_rating INTEGER CHECK (perceived_accuracy_rating BETWEEN 1 AND 5),
    clarity_rating INTEGER CHECK (clarity_rating BETWEEN 1 AND 5),
    user_comment TEXT,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_user_feedback_scan ON user_feedback(scan_id);
```

---

## 4. Data Dictionary

| Table Name | Column Name | Data Type | Nullable | Description & Business Rules |
| :--- | :--- | :--- | :---: | :--- |
| **`sessions`** | `session_id` | `UUID` | No | Primary key uniquely identifying an anonymous user session. |
| | `ip_hash` | `VARCHAR(64)` | No | SHA-256 salted hash of client IP address. *(The `sessions` table exists in the schema but is not populated by the current single-user application.)* |
| | `last_active_at` | `TIMESTAMPTZ` | No | Timestamp of the most recent scan initiated in this session. |
| **`scans`** | `scan_id` | `UUID` | No | Primary key identifying a single screenshot analysis job. |
| | `file_sha256` | `VARCHAR(64)` | No | SHA-256 hash of the uploaded image (or of the masked text for text scans). Informational; scans are not de-duplicated. |
| | `processing_status`| `VARCHAR(20)` | No | Lifecycle status: `PENDING`, `PROCESSING`, `COMPLETED`, or `FAILED`. |
| | `total_latency_ms` | `REAL` | Yes | End-to-end execution duration in milliseconds. |
| **`scan_images`** | `storage_uri` | `VARCHAR(512)`| No | Path of the stored screenshot inside the application's `storage/uploads` folder. The file name is server-generated (`<hash16>_<random12>.png`); the client file name is never used. |
| | `annotated_uri` | `VARCHAR(512)`| Yes | Internal path to image with rendered visual bounding boxes. |
| | `expires_at` | `TIMESTAMPTZ` | No | Automatic deletion timestamp (default: `created_at + 30 minutes`). |
| | `is_purged` | `BOOLEAN` | No | Flag indicating whether the underlying binary has been deleted. |
| **`brand_catalog`**| `brand_name` | `VARCHAR(100)`| No | Standardized brand identity (e.g., "PayPal", "Microsoft"). |
| | `official_website`| `VARCHAR(255)`| No | Authoritative base URL (e.g., `https://www.paypal.com`). |
| **`detected_objects`**| `object_class` | `VARCHAR(50)` | No | Class label: `brand_logo`, `password_field`, `qr_code`, `payment_button`, `warning_banner`. |
| | `matched_brand_id` | `INTEGER` | Yes | Catalog brand recognised from the on-screen wordmark (set for `brand_logo` rows). |
| | `confidence` | `REAL` | No | Heuristic confidence ($0.00$ to $1.00$): 0.90 when the element was confirmed in the pixels, 0.60 when inferred from text alone. |
| | `box_xmin..ymax`| `REAL` | No | Normalized bounding coordinates within unit range $[0.0, 1.0]$. |
| **`detected_urls`**| `root_domain` | `VARCHAR(255)`| No | Registrable domain (e.g., `account-verify.xyz`, `scb.co.th`); the full address for IP hosts. |
| | `threat_status` | `VARCHAR(20)` | No | `CLEAN`, `SUSPICIOUS` (structural heuristics fired) or `MALICIOUS` (listed in the local threat list). |
| | `is_homoglyph` | `BOOLEAN` | No | True if domain contains non-ASCII lookalike characters or Punycode prefix. |
| **`risk_assessments`**| `composite_risk_score`| `INTEGER` | No | Calibrated threat score ($0$ to $100$). |
| | `severity_tier` | `VARCHAR(20)` | No | Severity category: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| | `threat_override_applied`| `BOOLEAN` | No | True if a match in the local malicious-domain list clamped the score to $\ge 85$. |
| | `text_phishing_score` | `INTEGER` | No | Score ($0$ to $100$) from the text archetypes alone. |
| **`ocr_extractions`**| `raw_text_sanitized` | `TEXT` | No | Extracted (or pasted) text **after** PII masking. Unmasked text is never stored. |
| | `line_coordinates` | `JSON` | No | Masked text lines with normalized boxes, used for line-by-line highlighting. |
| **`risk_indicators`**| `indicator_code` | `VARCHAR(50)` | No | Stable ASCII rule identifier (e.g., `IND_BRAND_IMPERSONATION`, `IND_LOOKALIKE_DOMAIN`, `IND_OTP_SHARING_REQUEST`). |
| | `weight_applied`| `INTEGER` | No | Number of points added to composite score by this indicator. |
| | `layman_explanation`| `TEXT` | No | Plain-language rationale displayed to the end user. |

---

## 5. Seed Data for Brand Catalog

```sql
INSERT INTO brand_catalog (brand_name, category, official_website) VALUES
('PayPal', 'Financial Services', 'https://www.paypal.com'),
('Microsoft', 'Technology & Cloud', 'https://www.microsoft.com'),
('Google', 'Technology & Search', 'https://www.google.com'),
('Apple', 'Consumer Tech', 'https://www.apple.com'),
('Amazon', 'E-Commerce', 'https://www.amazon.com'),
('Netflix', 'Entertainment / Streaming', 'https://www.netflix.com'),
('DHL', 'Logistics & Courier', 'https://www.dhl.com'),
('FedEx', 'Logistics & Courier', 'https://www.fedex.com'),
('Chase Bank', 'Banking & Finance', 'https://www.chase.com'),
('Wells Fargo', 'Banking & Finance', 'https://www.wellsfargo.com');

-- Populate Authoritative Domains
INSERT INTO brand_domains (brand_id, domain_pattern, is_primary) VALUES
(1, 'paypal.com', TRUE),
(1, 'paypal-communication.com', FALSE),
(2, 'microsoft.com', TRUE),
(2, 'live.com', FALSE),
(2, 'office.com', FALSE),
(3, 'google.com', TRUE),
(3, 'accounts.google.com', FALSE),
(4, 'apple.com', TRUE),
(4, 'icloud.com', FALSE),
(5, 'amazon.com', TRUE),
(6, 'netflix.com', TRUE),
(7, 'dhl.com', TRUE),
(8, 'fedex.com', TRUE),
(9, 'chase.com', TRUE),
(10, 'wellsfargo.com', TRUE);
```

---

## 6. Retention, Indexing & Maintenance Procedures

### 6.1 Ephemeral Storage Purge Daemon
To satisfy storage-limitation principles, a background task runs at start-up and then every 5 minutes (`backend/database/purge_daemon.py`). Each pass (1) deletes expired screenshot files and marks their rows `[PURGED]`, (2) sweeps `storage/uploads` and `storage/annotated` for stray files older than 30 minutes, and (3) deletes whole scan records older than `SCAN_RECORD_TTL_HOURS` (default 24). Only files inside the application's storage folder are ever deleted. The SQL below is the PostgreSQL reference equivalent of step 1:

```sql
-- Procedure to fetch expired unpurged files for physical disk unlinking
CREATE OR REPLACE FUNCTION get_expired_scan_images(batch_limit INT DEFAULT 100)
RETURNS TABLE(image_id UUID, storage_uri VARCHAR, annotated_uri VARCHAR) AS $$
BEGIN
    RETURN QUERY
    SELECT si.image_id, si.storage_uri, si.annotated_uri
    FROM scan_images si
    WHERE si.is_purged = FALSE
      AND si.expires_at <= CURRENT_TIMESTAMP
    LIMIT batch_limit;
END;
$$ LANGUAGE plpgsql;

-- Mark images as purged once file deletion is confirmed
CREATE OR REPLACE PROCEDURE mark_images_purged(target_ids UUID[]) AS $$
BEGIN
    UPDATE scan_images
    SET is_purged = TRUE,
        storage_uri = '[PURGED]',
        annotated_uri = '[PURGED]'
    WHERE image_id = ANY(target_ids);
END;
$$ LANGUAGE plpgsql;
```

### 6.2 Performance Optimization Indexes
- **Composite Index for In-Flight Scans:**  
  `CREATE INDEX idx_scans_active ON scans(scan_id, processing_status) WHERE processing_status IN ('PENDING', 'PROCESSING');`
- **Threat Intel Cache Expiration Index:**  
  `CREATE INDEX idx_threat_cache_active ON threat_intel_cache(domain_or_url) WHERE expires_at > CURRENT_TIMESTAMP;`
- **JSONB GIN Index on Coordinates:**  
  `CREATE INDEX idx_ocr_coordinates_gin ON ocr_extractions USING GIN (token_coordinates);`

---

## 7. As-Built Differences (SQLite / SQLAlchemy implementation)

| Topic | Reference design above | Delivered implementation |
| :--- | :--- | :--- |
| Engine | PostgreSQL 15+ | SQLite file `sdcv.db` next to the application (override with `DATABASE_URL`) |
| Cache | Redis | None. Threat-list entries are rows in `threat_intel_cache` |
| Image storage | Encrypted S3 / object storage | Local folder `storage/` (not encrypted) |
| Types | `UUID`, `JSONB`, `TIMESTAMPTZ` | `VARCHAR(36)` UUID strings, `JSON`, naive UTC `DATETIME` |
| CHECK constraints, partial and GIN indexes, PL/pgSQL functions | Defined | Not created; equivalent rules are enforced in application code |
| Schema upgrades | Migration tool | `create_all` plus a small additive migration in `backend/database/connection.py` that adds `line_coordinates`, `threat_status` and `text_phishing_score` to databases created by older builds |
| `sessions`, `survey_responses` | Present | `sessions` exists but is unused; `survey_responses` is not implemented (ratings are stored in `user_feedback`) |
| Deletion | `ON DELETE CASCADE` | Same, with `PRAGMA foreign_keys=ON` and `PRAGMA secure_delete=ON` so deleted text is overwritten in the file |
| Seed data | 10 brands | 60 brands with official domains and 16 demonstration malicious domains (`backend/database/seed.py`); missing brands are added and official domains are updated at every start |
| Retention | Images 30 minutes; PII logs 30 days | Images 30 minutes; scan records 24 hours by default |

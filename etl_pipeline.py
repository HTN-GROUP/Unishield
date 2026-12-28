
import os
import requests
import pandas as pd
import psycopg2

from pydantic import BaseModel, Field, ValidationError
from typing import Optional
from dotenv import load_dotenv


# ==========================================
# 1. ENVIRONMENT CONFIGURATION
# ==========================================

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
NVD_API_KEY = os.getenv("NVD_API_KEY")


# ==========================================
# 2. PYDANTIC DATA MODEL
# ==========================================

class VulnerabilityRecord(BaseModel):
    cve_id: str
    description: str
    cvss_score: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=10.0
    )
    severity: Optional[str] = "UNKNOWN"
    is_kev: bool = False


# ==========================================
# 3. EXTRACT DATA FROM NVD AND CISA KEV
# ==========================================

def extract_data():

    print("\nStep 1: Extracting data from NVD and CISA KEV...")

    vulnerabilities = []
    kev_cves = set()

    # Fetch CISA KEV catalog
    kev_url = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )

    try:
        response = requests.get(kev_url, timeout=20)
        response.raise_for_status()

        kev_data = response.json()

        for item in kev_data.get("vulnerabilities", []):
            cve_id = item.get("cveID")

            if cve_id:
                kev_cves.add(cve_id)

        print(f"CISA KEV records loaded: {len(kev_cves)}")

    except requests.RequestException as error:
        print(f"CISA KEV API error: {error}")

    # Fetch NVD vulnerability data
    nvd_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    headers = {
        "User-Agent": "UniShield-Security-App/1.0"
    }

    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:
        response = requests.get(
            nvd_url,
            headers=headers,
            timeout=30
        )

        response.raise_for_status()

        nvd_data = response.json()
        items = nvd_data.get("vulnerabilities", [])

        for item in items:

            cve_item = item.get("cve", {})
            cve_id = cve_item.get("id")

            if not cve_id:
                continue

            # Extract English description
            descriptions = cve_item.get("descriptions", [])

            description = next(
                (
                    d.get("value")
                    for d in descriptions
                    if d.get("lang") == "en"
                ),
                "No description available"
            )

            # Extract CVSS score and severity
            cvss_score = None
            severity = "UNKNOWN"

            metrics = cve_item.get("metrics", {})

            cvss_metrics = (
                metrics.get("cvssMetricV31")
                or metrics.get("cvssMetricV30")
            )

            if cvss_metrics:

                cvss_data = cvss_metrics[0].get(
                    "cvssData", {}
                )

                cvss_score = cvss_data.get("baseScore")

                severity = cvss_data.get(
                    "baseSeverity", "UNKNOWN"
                ).upper()

            # Check CISA KEV membership
            is_kev = cve_id in kev_cves

            vulnerabilities.append({
                "cve_id": cve_id,
                "description": description[:500],
                "cvss_score": cvss_score,
                "severity": severity,
                "is_kev": is_kev
            })

        print(
            f"NVD records successfully extracted: "
            f"{len(vulnerabilities)}"
        )

    except requests.RequestException as error:
        print(f"NVD API error: {error}")

    except ValueError as error:
        print(f"NVD JSON parsing error: {error}")

    return vulnerabilities


# ==========================================
# 4. TRANSFORM AND VALIDATE DATA
# ==========================================

def transform_and_validate(raw_data):

    print("\nStep 2: Transforming and validating data...")

    if not raw_data:
        print("No data available for transformation.")
        return []

    df = pd.DataFrame(raw_data)

    # Remove duplicate CVE records
    df = df.drop_duplicates(subset=["cve_id"])

    # Handle missing values
    df["description"] = df["description"].fillna(
        "No description available"
    )

    df["severity"] = df["severity"].fillna("UNKNOWN")

    df["is_kev"] = df["is_kev"].fillna(False)

    # Keep missing CVSS scores as None
    df["cvss_score"] = df["cvss_score"].where(
        pd.notna(df["cvss_score"]), None
    )

    validated_records = []

    for _, row in df.iterrows():

        try:
            record = VulnerabilityRecord(
                cve_id=row["cve_id"],
                description=row["description"],
                cvss_score=row["cvss_score"],
                severity=row["severity"],
                is_kev=row["is_kev"]
            )

            validated_records.append(
                record.model_dump()
            )

        except ValidationError as error:
            print(
                f"Validation failed for "
                f"{row['cve_id']}: {error}"
            )

    print(
        f"Valid records: {len(validated_records)}"
    )

    return validated_records


# ==========================================
# 5. LOAD DATA INTO NEON POSTGRESQL
# ==========================================

def load_to_neon(records):

    print("\nStep 3: Loading data into Neon PostgreSQL...")

    if not records:
        print("No valid records available for database loading.")
        return

    if not DATABASE_URL:
        print("Error: DATABASE_URL is missing from .env file.")
        return

    connection = None

    try:

        connection = psycopg2.connect(DATABASE_URL)

        with connection.cursor() as cursor:

            # Create table only if it does not already exist
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    cve_id VARCHAR(50) PRIMARY KEY,
                    description TEXT,
                    cvss_score NUMERIC(3,1),
                    severity VARCHAR(20),
                    is_kev BOOLEAN DEFAULT FALSE
                );
            """)

            # Insert new records or update existing records
            insert_query = """
                INSERT INTO vulnerabilities (
                    cve_id,
                    description,
                    cvss_score,
                    severity,
                    is_kev
                )
                VALUES (%s, %s, %s, %s, %s)

                ON CONFLICT (cve_id)
                DO UPDATE SET
                    description = EXCLUDED.description,
                    cvss_score = EXCLUDED.cvss_score,
                    severity = EXCLUDED.severity,
                    is_kev = EXCLUDED.is_kev;
            """

            values = [
                (
                    rec["cve_id"],
                    rec["description"],
                    rec["cvss_score"],
                    rec["severity"],
                    rec["is_kev"]
                )
                for rec in records
            ]

            cursor.executemany(insert_query, values)

        connection.commit()

        print(
            f"Successfully loaded {len(records)} "
            "records into Neon PostgreSQL!"
        )

    except psycopg2.Error as error:

        if connection:
            connection.rollback()

        print(f"Database loading failed: {error}")

    finally:

        if connection:
            connection.close()


# ==========================================
# 6. MAIN ETL EXECUTION
# ==========================================

if __name__ == "__main__":

    raw_data = extract_data()

    cleaned_data = transform_and_validate(raw_data)

    load_to_neon(cleaned_data)

    print("\nUniShield ETL Pipeline Execution Completed!")

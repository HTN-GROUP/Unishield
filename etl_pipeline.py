import os
import requests
import pandas as pd
import matplotlib.pyplot as plt
import psycopg2

from typing import Optional
from pydantic import BaseModel, Field, ValidationError
from dotenv import load_dotenv


# Environment variables
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()

USING_SAMPLE_DATA = False


# 1. Pydantic Validation Model

class VulnerabilityRecord(BaseModel):
    cve_id: str = Field(min_length=1)
    description: str = Field(min_length=1)

    cvss_score: Optional[float] = Field(
        None,
        ge=0,
        le=10
    )

    severity: str = "UNKNOWN"
    is_kev: bool = False


# 2. Extract Data from APIs

def extract_data():

    global USING_SAMPLE_DATA

    print("\nSTEP 1: DATA EXTRACTION")

    vulnerabilities = []
    kev_cves = set()

    # CISA KEV API

    kev_url = (
        "https://www.cisa.gov/sites/default/files/"
        "feeds/known_exploited_vulnerabilities.json"
    )

    try:

        response = requests.get(
            kev_url,
            timeout=15
        )

        print("CISA Status:", response.status_code)

        if response.status_code == 200:

            data = response.json()

            for item in data.get("vulnerabilities", []):

                cve_id = item.get("cveID")

                if cve_id:
                    kev_cves.add(cve_id)

            print("KEV Records:", len(kev_cves))

        else:

            print("CISA API unavailable")

    except requests.RequestException as error:

        print("CISA API Error:", error)


    # NVD API

    nvd_url = (
        "https://services.nvd.nist.gov/"
        "rest/json/cves/2.0"
    )

    headers = {
        "User-Agent": "UniShield-Security-App/1.0"
    }


    params = {
        "resultsPerPage": 100
    }

    try:

        response = requests.get(
            nvd_url,
            headers=headers,
            params=params,
            timeout=20
        )

        print("NVD Status:", response.status_code)

        # New diagnostic lines

        print("Request URL:", response.url)

        print(
            "API Key Present:",
            bool(NVD_API_KEY)
        )

        print(
            "NVD Message:",
            response.headers.get("message")
        )

        if response.status_code == 200:

            data = response.json()

            for item in data.get("vulnerabilities", []):

                cve = item.get("cve", {})

                cve_id = cve.get("id")

                description = "No description available"

                for desc in cve.get("descriptions", []):

                    if desc.get("lang") == "en":

                        description = desc.get(
                            "value",
                            description
                        )

                        break

                score = 0.0
                severity = "UNKNOWN"

                metrics = cve.get("metrics", {})

                cvss = (
                    metrics.get("cvssMetricV31")
                    or metrics.get("cvssMetricV30")
                )

                if cvss:

                    cvss_data = cvss[0].get(
                        "cvssData",
                        {}
                    )

                    score = cvss_data.get(
                        "baseScore",
                        0.0
                    )

                    severity = cvss_data.get(
                        "baseSeverity",
                        "UNKNOWN"
                    )

                vulnerabilities.append({

                    "cve_id": cve_id,

                    "description": description[:500],

                    "cvss_score": score,

                    "severity": severity,

                    "is_kev": cve_id in kev_cves
                })

        elif response.status_code == 429:

            print("API Rate Limit Exceeded")

        elif response.status_code >= 500:

            print("NVD Server Error")

        else:

            print("NVD API Request Failed")

    except requests.exceptions.Timeout:

        print("NVD API Request Timeout")

    except requests.RequestException as error:

        print("NVD API Error:", error)


    # Existing sample fallback

    if not vulnerabilities:

        USING_SAMPLE_DATA = True

        print("Warning: Using SAMPLE DATA")

        vulnerabilities = [

            {
                "cve_id": "CVE-2023-1111",
                "description": "Sample medium vulnerability",
                "cvss_score": 5.3,
                "severity": "MEDIUM",
                "is_kev": False
            },

            {
                "cve_id": "CVE-2023-2222",
                "description": "Sample critical vulnerability",
                "cvss_score": 9.8,
                "severity": "CRITICAL",
                "is_kev": True
            },

            {
                "cve_id": "CVE-2023-3333",
                "description": "Sample high vulnerability",
                "cvss_score": 7.5,
                "severity": "HIGH",
                "is_kev": False
            },

            {
                "cve_id": "CVE-2023-4444",
                "description": "Sample low vulnerability",
                "cvss_score": 3.1,
                "severity": "LOW",
                "is_kev": False
            }
        ]

    print("Extracted Rows:", len(vulnerabilities))

    return vulnerabilities


# 3. Transform and Validate

def transform_and_validate(raw_data):

    print("\nSTEP 2: DATA TRANSFORMATION")

    df = pd.DataFrame(raw_data)

    print("Before Cleaning:", len(df))

    # Remove duplicate CVE IDs

    df = df.drop_duplicates(
        subset=["cve_id"]
    )

    # Handle missing values

    df["severity"] = df["severity"].fillna(
        "UNKNOWN"
    )

    df["cvss_score"] = df["cvss_score"].fillna(
        0.0
    )

    df["description"] = df["description"].fillna(
        "No description available"
    )

    print("After Cleaning:", len(df))

    validated_records = []
    rejected_records = []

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

            rejected_records.append(
                row.to_dict()
            )

            print(
                "Rejected:",
                row.get("cve_id"),
                error
            )

    # Save rejected records

    pd.DataFrame(rejected_records).to_csv(

        "rejected_records.csv",

        index=False
    )

    print("Valid Records:", len(validated_records))

    print("Rejected Records:", len(rejected_records))

    return validated_records


# 4. CSV Export and Verification

def save_csv(records):

    print("\nSTEP 3: CSV EXPORT")

    columns = [

        "cve_id",

        "description",

        "cvss_score",

        "severity",

        "is_kev"
    ]

    df = pd.DataFrame(
        records,
        columns=columns
    )

    df.to_csv(

        "vulnerabilities.csv",

        index=False
    )

    loaded_df = pd.read_csv(
        "vulnerabilities.csv"
    )

    print("CSV Saved Successfully")

    print("CSV Rows:", len(loaded_df))

    return loaded_df


# 5. Exploratory Data Analysis

def perform_eda(df):

    print("\nSTEP 4: EXPLORATORY DATA ANALYSIS")

    if df.empty:

        print("No data available for EDA")

        return

    print("\nDataset Shape:")

    print(df.shape)

    print("\nMissing Values:")

    print(df.isnull().sum())

    print("\nDuplicate Records:")

    print(df.duplicated().sum())

    print("\nSeverity Distribution:")

    print(df["severity"].value_counts())

    print("\nAverage CVSS Score:")

    print(df["cvss_score"].mean())

    print("\nKEV Distribution:")

    print(df["is_kev"].value_counts())

    # Severity graph

    df["severity"].value_counts().plot(

        kind="bar",

        title="Vulnerability Severity Distribution",

        xlabel="Severity",

        ylabel="Total Vulnerabilities"
    )

    plt.tight_layout()

    plt.savefig("severity_analysis.png")

    plt.close()

    print("\nEDA Graph Saved Successfully")


# 6. Load Data into Neon Database

def load_to_neon(records):

    print("\nSTEP 5: DATABASE LOADING")

    if not records:

        print("No records to load")

        return

    if not DATABASE_URL:

        print("DATABASE_URL not found")

        return

    try:

        connection = psycopg2.connect(
            DATABASE_URL
        )

        cursor = connection.cursor()

        # Preserve existing database table

        cursor.execute("""

            CREATE TABLE IF NOT EXISTS vulnerabilities (

                cve_id VARCHAR(50) PRIMARY KEY,

                description TEXT,

                cvss_score NUMERIC(3,1),

                severity VARCHAR(20),

                is_kev BOOLEAN

            );

        """)

        for rec in records:

            cursor.execute("""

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

            """, (

                rec["cve_id"],

                rec["description"],

                rec["cvss_score"],

                rec["severity"],

                rec["is_kev"]

            ))

        connection.commit()

        cursor.close()

        connection.close()

        print("Neon Database Updated Successfully")

    except Exception as error:

        print("Database Loading Failed:", error)


# 7. Main ETL Pipeline

if __name__ == "__main__":

    print("\n===== UniShield ETL Pipeline =====")

    raw = extract_data()

    cleaned_valid_data = transform_and_validate(
        raw
    )

    df = save_csv(
        cleaned_valid_data
    )

    perform_eda(df)

    if USING_SAMPLE_DATA:

        print(
            "Sample data: database loading skipped."
        )

    else:

        load_to_neon(
            cleaned_valid_data
        )

    print("\n===== ETL Pipeline Finished =====")

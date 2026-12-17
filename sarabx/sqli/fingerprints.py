"""Passive database error-fingerprint detection for SARABX SQLi analysis (V1.4).

Scans HTTP responses or local log/HTML files for leaked database error
signatures across MySQL/MariaDB, PostgreSQL, SQLite, MSSQL, Oracle, and common
ORMs without sending any SQL injection payloads.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class DatabaseEngine(StrEnum):
    """Database engine family identified from a leaked error signature."""

    MYSQL = "MySQL/MariaDB"
    POSTGRESQL = "PostgreSQL"
    SQLITE = "SQLite"
    MSSQL = "Microsoft SQL Server"
    ORACLE = "Oracle"
    GENERIC = "Generic SQL/ORM"


class SqlErrorMatch(BaseModel):
    """Structured match for a passively observed SQL/database error signature."""

    model_config = ConfigDict(frozen=True)

    engine: DatabaseEngine
    pattern_name: str
    matched_text: str
    snippet: str
    confidence_score: float
    line_number: int = 1


_SQL_ERROR_PATTERNS: tuple[tuple[DatabaseEngine, str, re.Pattern[str], float], ...] = (
    # MySQL / MariaDB
    (
        DatabaseEngine.MYSQL,
        "mysql_syntax_error",
        re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
        0.85,
    ),
    (
        DatabaseEngine.MYSQL,
        "mysql_driver_exception",
        re.compile(
            r"(?:MySQLSyntaxErrorException|mysqli_sql_exception|Warning:\s*mysql[i]?_)",
            re.IGNORECASE,
        ),
        0.80,
    ),
    (
        DatabaseEngine.MYSQL,
        "mysql_mariadb_server_version",
        re.compile(
            r"check the manual that corresponds to your (?:MySQL|MariaDB) server",
            re.IGNORECASE,
        ),
        0.85,
    ),
    # PostgreSQL
    (
        DatabaseEngine.POSTGRESQL,
        "postgres_syntax_error",
        re.compile(r"ERROR:\s+syntax error at or near\s+[\"']", re.IGNORECASE),
        0.85,
    ),
    (
        DatabaseEngine.POSTGRESQL,
        "postgres_driver_exception",
        re.compile(
            r"(?:PG::SyntaxError|PSQLException|PostgreSQL query failed|pg_query\(\):)",
            re.IGNORECASE,
        ),
        0.80,
    ),
    # SQLite
    (
        DatabaseEngine.SQLITE,
        "sqlite_operational_error",
        re.compile(
            r"(?:sqlite3\.OperationalError|SQLITE_ERROR|SQLite3::SQLException)",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        DatabaseEngine.SQLITE,
        "sqlite_syntax_near",
        re.compile(r"near\s+\"[^\"]{1,40}\":\s*syntax error", re.IGNORECASE),
        0.80,
    ),
    # Microsoft SQL Server
    (
        DatabaseEngine.MSSQL,
        "mssql_unclosed_quote",
        re.compile(r"unclosed quotation mark after the character string", re.IGNORECASE),
        0.85,
    ),
    (
        DatabaseEngine.MSSQL,
        "mssql_driver_error",
        re.compile(
            r"(?:Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|"
            r"System\.Data\.SqlClient\.SqlException|Incorrect syntax near)",
            re.IGNORECASE,
        ),
        0.80,
    ),
    # Oracle
    (
        DatabaseEngine.ORACLE,
        "oracle_ora_code",
        re.compile(r"\bORA-(?:00933|01756|00907|00936|00942|01722)\b"),
        0.85,
    ),
    (
        DatabaseEngine.ORACLE,
        "oracle_driver_exception",
        re.compile(r"(?:OracleException|quoted string not properly terminated)", re.IGNORECASE),
        0.80,
    ),
    # Generic SQL / ORM
    (
        DatabaseEngine.GENERIC,
        "generic_sqlstate",
        re.compile(r"SQLSTATE\[(?:42000|42601|HY000|22P02)\]", re.IGNORECASE),
        0.75,
    ),
    (
        DatabaseEngine.GENERIC,
        "generic_orm_exception",
        re.compile(
            r"(?:PDOException|ActiveRecord::StatementInvalid|SQLAlchemyError|"
            r"django\.db\.utils\.ProgrammingError)",
            re.IGNORECASE,
        ),
        0.75,
    ),
)


def _clean_snippet(text: str, start: int, end: int, radius: int = 55) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return " ".join(text[left:right].replace("\r", " ").replace("\n", " ").split())


def detect_sql_errors(text: str) -> list[SqlErrorMatch]:
    """Scan ``text`` passively for leaked database/SQL error fingerprints."""
    if not text:
        return []

    matches: list[SqlErrorMatch] = []
    seen_patterns: set[str] = set()

    for engine, pattern_name, regex, confidence in _SQL_ERROR_PATTERNS:
        found = regex.search(text)
        if found is None or pattern_name in seen_patterns:
            continue
        seen_patterns.add(pattern_name)
        line_num = text.count("\n", 0, found.start()) + 1
        matches.append(
            SqlErrorMatch(
                engine=engine,
                pattern_name=pattern_name,
                matched_text=found.group(0),
                snippet=_clean_snippet(text, found.start(), found.end()),
                confidence_score=confidence,
                line_number=line_num,
            )
        )

    return matches

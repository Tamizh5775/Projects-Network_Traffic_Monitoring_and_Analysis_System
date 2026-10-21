# Network Traffic Monitoring and Analysis System (V1)

A local learning project that reads an existing PCAP or PCAPNG file, extracts packet metadata with Scapy, saves it in MySQL, and runs traffic summaries with SQL. It does not capture live traffic, store payloads, detect attacks with certainty, or take network actions.

## V1 features

- Incremental offline import of `.pcap`, `.pcapng`, and `.cap` files, with duplicate detection by SHA-256.
- Metadata for IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP, and other packets; payload bytes are never stored.
- MySQL sessions and packet tables, foreign keys, and query indexes.
- SQL totals, protocol counts, top IPs, source-IP summaries, time buckets, and packet filters.
- CSV export for filtered packets and protocol summaries.
- A numbered CLI and unit tests using synthetic packets and mocked query execution.

## Architecture and data flow

```text
PCAP/PCAPNG file
       |
       v
Scapy incremental reader -> packet_parser (metadata only)
       |                           |
       +------ batched inserts ----+
                    |
                    v
             MySQL packets <-> capture_sessions
                    |
           parameterized SQL analytics
              /              \
       CLI display          CSV reports
```

Packet parsing means converting one Scapy packet into timestamp, addresses, protocol, ports, and byte length. Metadata storage means inserting those fields into MySQL without payload. SQL analytics means asking MySQL to count, sum, group, filter, and sort the stored rows. Anomaly indicators would be simple configurable heuristics; V1 deliberately leaves them as a future extension, because packet volume alone cannot establish an attack.

## Project layout

```text
main.py                 menu and application entry point
config.py               environment configuration
database/               MySQL connection and repeatable schema
analyzer/               parser, importer, and SQL analytics
reports/                CSV writing
tests/                  isolated pytest unit tests
```

## Prerequisites

- Ubuntu Linux, Python 3.11+, and MySQL 8.x.
- A capture file you are authorized to analyze. Offline file reading does not require administrator privileges.

## Setup

From the project directory:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip mysql-server
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and supply the MySQL host, port, application username, password, and database name. Do not commit `.env`.

### Create the database and restricted application account

An administrator runs this separately in MySQL. The application itself does not create databases and does not drop or reset tables:

```sql
CREATE DATABASE network_traffic CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER 'traffic_app'@'localhost' IDENTIFIED BY 'choose_a_strong_password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, REFERENCES
  ON network_traffic.* TO 'traffic_app'@'localhost';
FLUSH PRIVILEGES;
```

Set `DB_USER=traffic_app` and the chosen password in `.env`. For a remote MySQL host, the administrator must adapt the account host part and network policy. Table creation privileges are needed for the first schema initialization; they can be removed afterward if desired.

## Initialize and run

```bash
source .venv/bin/activate
python main.py
```

Choose menu option **1** to create missing tables. Schema statements use `CREATE TABLE IF NOT EXISTS`; existing tables and data are not reset. Then choose **2** and enter a capture path, for example `samples/example.pcap`. No sample capture is bundled, so use a file you already have or obtain one from an appropriate educational source.

The importer stores the import session before reading. It processes packets incrementally and writes batches. On a processing failure, it rolls back the active transaction, removes any previously committed packet batches for that session, and marks the retained session as failed. A duplicate file hash produces a clear duplicate message. Individual packet parsing errors increment the skipped count.

Use options **3–8** for sessions and SQL analytics. Filters accept session ID, protocol, IP, and UTC timestamps in `YYYY-MM-DD HH:MM:SS` format. Option **9** exports either packet records or a protocol summary; the destination directory is created as needed and an existing report is never overwritten silently.

## SQL examples

The overview uses `COUNT(*)` and `SUM(packet_size)`:

```sql
SELECT COUNT(*) AS total_packets, SUM(packet_size) AS total_bytes
FROM packets WHERE session_id = 1;
```

Protocol distribution groups and sorts in MySQL:

```sql
SELECT protocol, COUNT(*) AS packet_count, SUM(packet_size) AS total_bytes
FROM packets WHERE session_id = 1
GROUP BY protocol ORDER BY packet_count DESC;
```

Top source addresses use `GROUP BY`, `ORDER BY`, and `LIMIT`. Runtime values are bound as parameters. Dynamic SQL expressions such as the source/destination column and time grouping are selected only from explicit allowlists.

The CLI prints rows as named fields separated by `|`. CSV outputs use a header row and UTF-8 encoding. Database timestamps are UTC stored in MySQL `DATETIME` columns; these values are interpreted as UTC by the application.

## Tests

```bash
source .venv/bin/activate
pytest -q
```

Unit tests create Scapy packets in memory and do not need root, live traffic, or MySQL. MySQL integration behavior still needs verification against a local MySQL 8 instance configured with the account above.

## Troubleshooting

- **Could not connect to MySQL:** check that MySQL is running, `.env` exists, and DB settings match the administrator-created account.
- **Access denied / schema initialization denied:** ask the MySQL administrator to grant the listed database privileges. The app account may lack permission to create a database; that step belongs to the administrator.
- **Duplicate capture:** the same file contents were already imported. V1 intentionally does not auto-delete or re-import records.
- **Unsupported file:** use `.pcap`, `.pcapng`, or `.cap`; verify the file is complete and readable.
- **Invalid capture/import failure:** Scapy may be unable to decode a damaged file. The failed session is retained for diagnosis; partial packet rows are cleaned up.
- **Permission denied for CSV:** choose a writable output directory and a new filename.

## Database design

`capture_sessions` records file identity, start/end times, counts, status, and an error summary. A unique SHA-256 index blocks accidental repeat imports. `packets` references its session and stores only the timestamp, IP endpoints, protocol, optional ports, and length. IP columns are nullable to support ARP and non-IP packets. Indexes cover session, timestamp, protocol, endpoints, and session plus timestamp for common searches.

## Limitations and next steps

V1 is a single-user local learning tool. It does not capture live packets, retain payloads, implement anomaly rules, or provide dashboards/authentication. Future work could add a configurable volume indicator, integration tests against a dedicated disposable MySQL database, and richer CLI pagination. Any anomaly result should be described as a potential indicator, not proof of an attack.

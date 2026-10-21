"""Menu-driven local network traffic analysis application."""
from datetime import datetime

from analyzer import analytics
from analyzer.importer import DuplicateCaptureError, import_capture
from database.connection import initialize_schema
from reports.csv_exporter import export_rows


def show(rows):
    if not rows:
        print("No results found.")
        return
    for row in rows:
        print(" | ".join(f"{key}: {value}" for key, value in row.items()))


def optional_filters():
    session = input("Session ID (Enter for all): ").strip()
    protocol = input("Protocol (Enter for all): ").strip() or None
    ip = input("Source or destination IP (Enter for all): ").strip() or None
    start_text = input("Start time UTC YYYY-MM-DD HH:MM:SS (Enter for none): ").strip()
    end_text = input("End time UTC YYYY-MM-DD HH:MM:SS (Enter for none): ").strip()
    parse = lambda value: datetime.strptime(value, "%Y-%m-%d %H:%M:%S") if value else None
    return {"session_id": int(session) if session else None, "protocol": protocol, "ip": ip,
            "start": parse(start_text), "end": parse(end_text)}


def run():
    actions = {
        "1": lambda: (initialize_schema(), print("Schema is ready.")),
        "2": lambda: print(import_capture(input("Capture file path: ").strip())),
        "3": lambda: show(analytics.session_list()),
        "4": lambda: print(analytics.traffic_overview(**optional_filters())),
        "5": lambda: show(analytics.protocol_statistics(**optional_filters())),
        "6": lambda: show(analytics.top_ips("source", **optional_filters())),
        "7": lambda: show(analytics.top_ips("destination", **optional_filters())),
        "8": lambda: show(analytics.packet_records(**optional_filters())),
    }
    while True:
        print("\nNetwork Traffic Monitoring and Analysis System")
        print("1. Initialize/check schema  2. Import capture  3. List sessions")
        print("4. Traffic overview  5. Protocol statistics  6. Top sources")
        print("7. Top destinations  8. Search/filter packets  9. Export CSV  10. Exit")
        choice = input("Select: ").strip()
        if choice == "10":
            return
        if choice == "9":
            kind = input("Export type (1 packets, 2 protocol summary): ").strip()
            filters = optional_filters()
            packet_export = kind == "1"
            rows = analytics.stream_packet_records(**filters) if packet_export else analytics.protocol_statistics(**filters)
            path = input("Output path (default reports/report.csv): ").strip() or "reports/report.csv"
            try:
                fields = (["id", "session_id", "timestamp", "source_ip", "destination_ip", "protocol",
                           "source_port", "destination_port", "packet_size"] if packet_export else
                          ["protocol", "packet_count", "total_bytes"])
                print(f"Wrote {export_rows(rows, path, fields=fields)}")
            except (OSError, ValueError) as exc:
                print(f"Export failed: {exc}")
            continue
        action = actions.get(choice)
        if not action:
            print("Choose a number from 1 to 10.")
            continue
        try:
            action()
        except DuplicateCaptureError as exc:
            print(f"Duplicate capture: {exc}")
        except (ValueError, OSError, ConnectionError) as exc:
            print(f"Could not complete request: {exc}")
        except Exception as exc:
            print(f"Database or application error: {exc}")


if __name__ == "__main__":
    run()

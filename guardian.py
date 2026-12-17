import csv
import os
import re
import time
import yaml

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

with open(os.path.join(BASE_DIR, "desired_state.yaml")) as f:
    POLICY = yaml.safe_load(f)

with open(os.path.join(BASE_DIR, "inventory.yaml")) as f:
    INVENTORY = yaml.safe_load(f)


XYZ = POLICY["project"]["xyz"]
POLL_INTERVAL = POLICY["guardian"]["poll_interval"]
LOG_FILE = os.path.join(BASE_DIR, "monitoring_log_{}.csv".format(XYZ))

GOLDEN = POLICY["golden_state"]
SYSLOG_SERVER = POLICY["network"]["syslog_server"]

ROUTERS = POLICY["devices"]["routers"]
SWITCHES = POLICY["devices"]["switches"]

GROUPS = INVENTORY["all"]["children"]
VARS = INVENTORY["all"]["vars"]

USERNAME = VARS["ansible_user"]
PASSWORD = VARS["ansible_password"]
ENABLE_PASSWORD = VARS["ansible_become_password"]


def check_hostname(prompt, expected_hostname):
    actual = re.sub(r"[#>]\s*$", "", prompt).strip()
    status = "COMPLIANT" if actual == expected_hostname else "DRIFT"

    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected_hostname,
        "actual": actual,
        "status": status
    }


def check_syslog(output):
    expected = SYSLOG_SERVER
    actual = "present" if expected in output else "missing"
    status = "COMPLIANT" if actual == "present" else "DRIFT"

    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": actual,
        "status": status
    }


def check_loopback(conn):
    interface = GOLDEN["router"]["loopback_interface"]
    expected_ip = GOLDEN["router"]["loopback_ip"]
    expected_description = GOLDEN["router"]["loopback_description"]

    brief = conn.send_command(
        "show ip interface brief | include {}".format(interface)
    )
    config = conn.send_command(
        "show running-config interface {}".format(interface)
    )

    problems = []

    if not brief.strip():
        problems.append("missing")
    else:
        fields = brief.split()

        if len(fields) < 6:
            problems.append("interface status unknown")
        else:
            actual_ip = fields[1]
            status = fields[-2]
            protocol = fields[-1]

            if status != "up" or protocol != "up":
                problems.append("shutdown")

            if actual_ip != expected_ip:
                problems.append("IP {}".format(actual_ip))

    if expected_description not in config:
        problems.append("description missing")

    actual = ", ".join(problems) if problems else "up + IP + description"
    expected = "up + {} + {}".format(
        expected_ip, expected_description
    )

    return {
        "code": "GS-03",
        "item": interface,
        "expected": expected,
        "actual": actual,
        "status": "DRIFT" if problems else "COMPLIANT"
    }


def check_vlan(conn):
    vlan_id = GOLDEN["switch"]["vlan_id"]
    vlan_name = GOLDEN["switch"]["vlan_name"]

    output = conn.send_command("show vlan id {}".format(vlan_id))

    vlan_line = None
    for line in output.splitlines():
        fields = line.split()
        if fields and fields[0] == str(vlan_id):
            vlan_line = fields
            break

    if vlan_line is None:
        actual = "missing"
        status = "DRIFT"
    else:
        actual = vlan_line[1] if len(vlan_line) > 1 else "unknown"
        status = "COMPLIANT" if actual == vlan_name else "DRIFT"

        if status == "DRIFT":
            actual = "renamed to {}".format(actual)

    return {
        "code": "GS-04",
        "item": "VLAN {}".format(vlan_id),
        "expected": vlan_name,
        "actual": actual,
        "status": status
    }


def get_devices():
    devices = []

    for role, names in [("router", ROUTERS), ("switch", SWITCHES)]:
        group = GROUPS["routers" if role == "router" else "switches"]["hosts"]

        for name in names:
            host_data = group[name]

            devices.append({
                "name": name,
                "role": role,
                "host": host_data["ansible_host"],
                "device_type": "cisco_ios",
                "username": USERNAME,
                "password": PASSWORD,
                "secret": ENABLE_PASSWORD,
                "conn_timeout": 8,
                "auth_timeout": 8,
                "banner_timeout": 8,
                "fast_cli": False
            })

    return devices


def unreachable_results(device, error):
    codes = [
        ("GS-01", "hostname"),
        ("GS-02", "syslog"),
        ("GS-03" if device["role"] == "router" else "GS-04",
         GOLDEN["router"]["loopback_interface"]
         if device["role"] == "router"
         else "VLAN {}".format(GOLDEN["switch"]["vlan_id"]))
    ]

    return [
        {
            "code": code,
            "item": item,
            "expected": "reachable",
            "actual": str(error),
            "status": "UNREACHABLE"
        }
        for code, item in codes
    ]


def poll_device(device):
    results = []
    conn = None

    try:
        conn = ConnectHandler(**{k: v for k, v in device.items() if k not in ("name", "role")})
        conn.enable()

        prompt = conn.find_prompt()
        results.append(check_hostname(prompt, device["name"]))

        syslog_output = conn.send_command(
            "show running-config | include logging host"
        )
        results.append(check_syslog(syslog_output))

        if device["role"] == "router":
            results.append(check_loopback(conn))
        else:
            results.append(check_vlan(conn))

    except Exception as error:
        return unreachable_results(device, error)

    finally:
        if conn:
            conn.disconnect()

    return results


def poll_all(devices):
    all_results = []

    with ThreadPoolExecutor(max_workers=len(devices)) as executor:
        futures = {
            executor.submit(poll_device, device): device
            for device in devices
        }

        for future in as_completed(futures):
            device = futures[future]

            try:
                results = future.result()
            except Exception as error:
                results = unreachable_results(device, error)

            for result in results:
                all_results.append((device["name"], result))

    return all_results


def write_csv(cycle, results):
    file_exists = os.path.isfile(LOG_FILE)

    with open(LOG_FILE, "a", newline="") as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for device, result in results:
            writer.writerow([
                timestamp,
                cycle,
                device,
                result["code"],
                result["item"],
                result["expected"],
                result["actual"],
                result["status"],
                "NONE"
            ])


def main():
    devices = get_devices()

    print("[GUARDIAN - {}] monitoring {} every {}s".format(
        XYZ,
        ", ".join(device["name"] for device in devices),
        POLL_INTERVAL
    ))

    cycle = 0

    try:
        while True:
            cycle += 1
            start = time.time()

            print("\n[{}] === cycle {} ===".format(
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                cycle
            ))

            results = poll_all(devices)

            for device, result in sorted(results, key=lambda x: x[0]):
                status = result["status"]

                if status == "COMPLIANT":
                    label = "[OK]"
                elif status == "DRIFT":
                    label = "[DRIFT]"
                else:
                    label = "[UNREACHABLE]"

                print("{} {} {} {}: {}".format(
                    label,
                    device,
                    result["code"],
                    result["item"],
                    result["actual"]
                ))

            write_csv(cycle, results)

            elapsed = time.time() - start
            print("polled {} devices in {:.2f}s".format(
                len(devices), elapsed
            ))

            time.sleep(max(0, POLL_INTERVAL - elapsed))

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Monitoring stopped.")


if __name__ == "__main__":
    main()

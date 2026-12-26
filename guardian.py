
import csv
import os
import re
import subprocess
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
MAX_HEAL_ATTEMPTS = POLICY["guardian"]["max_heal_attempts"]

PLAYBOOK = os.path.join(BASE_DIR, "deploy_golden.yaml")
INVENTORY_FILE = os.path.join(BASE_DIR, "inventory.yaml")
REPORT_FILE = os.path.join(
    BASE_DIR, "incident_report_{}.md".format(XYZ)
)
LOG_FILE = os.path.join(
    BASE_DIR, "monitoring_log_{}.csv".format(XYZ)
)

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

    actual = (
        ", ".join(problems)
        if problems
        else "up + IP + description"
    )

    expected = "up + {} + {}".format(
        expected_ip,
        expected_description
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

    output = conn.send_command(
        "show vlan id {}".format(vlan_id)
    )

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

    for role, names in [
        ("router", ROUTERS),
        ("switch", SWITCHES)
    ]:
        group = GROUPS[
            "routers" if role == "router" else "switches"
        ]["hosts"]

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
        (
            "GS-03" if device["role"] == "router" else "GS-04",
            GOLDEN["router"]["loopback_interface"]
            if device["role"] == "router"
            else "VLAN {}".format(GOLDEN["switch"]["vlan_id"])
        )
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
        conn = ConnectHandler(
            **{
                k: v
                for k, v in device.items()
                if k not in ("name", "role")
            }
        )

        conn.enable()

        prompt = conn.find_prompt()
        results.append(
            check_hostname(prompt, device["name"])
        )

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

    with ThreadPoolExecutor(
        max_workers=len(devices)
    ) as executor:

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


def write_csv(cycle, results, actions=None):
    file_exists = os.path.isfile(LOG_FILE)
    actions = actions or {}

    with open(LOG_FILE, "a", newline="") as f:
        writer = csv.writer(f)

        if not file_exists:
            writer.writerow([
                "timestamp",
                "cycle",
                "device",
                "code",
                "item",
                "expected",
                "actual",
                "status",
                "action"
            ])

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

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
                actions.get(device, "NONE")
            ])


def append_report(content):
    with open(REPORT_FILE, "a") as f:
        f.write(content + "\n")


def run_ansible(hosts):
    limit = ",".join(sorted(set(hosts)))

    command = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", limit
    ]

    print("[AUTO-HEAL] Command: {}".format(" ".join(command)))

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            timeout=120
        )

        output = result.stdout or ""
        print(output)

        return result.returncode, output

    except subprocess.TimeoutExpired as error:
        output = error.stdout or ""

        if isinstance(output, bytes):
            output = output.decode(errors="replace")

        print("[AUTO-HEAL] TIMEOUT setelah 120 detik.")
        print(output)

        return 124, output


def main():
    devices = get_devices()

    print(
        "[GUARDIAN - {}] monitoring {} every {}s".format(
            XYZ,
            ", ".join(device["name"] for device in devices),
            POLL_INTERVAL
        )
    )

    cycle = 0
    incident = None

    try:
        while True:
            cycle += 1
            start = time.time()

            print(
                "\n[{}] === cycle {} ===".format(
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    cycle
                )
            )

            results = poll_all(devices)
            actions = {}

            for device, result in sorted(
                results,
                key=lambda x: x[0]
            ):
                status = result["status"]

                if status == "COMPLIANT":
                    label = "[OK]"
                elif status == "DRIFT":
                    label = "[DRIFT]"
                else:
                    label = "[UNREACHABLE]"

                print(
                    "{} {} {} {}: {}".format(
                        label,
                        device,
                        result["code"],
                        result["item"],
                        result["actual"]
                    )
                )

            drift_devices = sorted(set(
                device
                for device, result in results
                if result["status"] == "DRIFT"
            ))

            has_unreachable = any(
                result["status"] == "UNREACHABLE"
                for device, result in results
            )

            if drift_devices:
                if incident is None:
                    incident = {
                        "start": datetime.now(),
                        "attempts": 0,
                        "devices": set(),
                        "escalated": False
                    }

                    append_report(
                        "\n## Incident - {}\n\n"
                        "Terdeteksi pada cycle {}.\n"
                        "Perangkat: {}\n".format(
                            incident["start"].strftime(
                                "%Y-%m-%d %H:%M:%S"
                            ),
                            cycle,
                            ", ".join(drift_devices)
                        )
                    )

                incident["devices"].update(drift_devices)

                if incident["attempts"] < MAX_HEAL_ATTEMPTS:
                    incident["attempts"] += 1
                    attempt = incident["attempts"]

                    print(
                        "\n[AUTO-HEAL] Attempt {}/{}".format(
                            attempt,
                            MAX_HEAL_ATTEMPTS
                        )
                    )

                    print(
                        "[AUTO-HEAL] Target: {}".format(
                            ", ".join(drift_devices)
                        )
                    )

                    for name in drift_devices:
                        actions[name] = "TRIGGER_ANSIBLE"

                    return_code, output = run_ansible(drift_devices)

                    append_report(
                        "\n### Attempt {}\n\n"
                        "Target: {}\n\n"
                        "Exit code: {}\n\n"
                        "```text\n{}\n```\n".format(
                            attempt,
                            ", ".join(drift_devices),
                            return_code,
                            output[-6000:]
                        )
                    )

                else:
                    print(
                        "\n[ESCALATE] Maksimum percobaan HEAL tercapai."
                    )

                    print(
                        "[ESCALATE] Action: ESCALATE_HUMAN"
                    )

                    for name in drift_devices:
                        actions[name] = "ESCALATE_HUMAN"

                    if not incident["escalated"]:
                        append_report(
                            "\n### ESCALATION\n\n"
                            "Maksimum {} percobaan tercapai. "
                            "Memerlukan tindakan manusia.\n".format(
                                MAX_HEAL_ATTEMPTS
                            )
                        )

                        incident["escalated"] = True

            elif incident is not None and not has_unreachable:
                recovered_at = datetime.now()

                recovery_seconds = (
                    recovered_at - incident["start"]
                ).total_seconds()

                print(
                    "\n[RECOVERED] Semua pemeriksaan kembali COMPLIANT."
                )

                print(
                    "[RECOVERED] Time to recover: {:.2f} seconds".format(
                        recovery_seconds
                    )
                )

                for name in incident["devices"]:
                    actions[name] = "VERIFIED_RECOVERED"

                append_report(
                    "\n### VERIFIED RECOVERED\n\n"
                    "Cycle: {}\n\n"
                    "Waktu pemulihan: {:.2f} detik.\n".format(
                        cycle,
                        recovery_seconds
                    )
                )

                incident = None

            write_csv(cycle, results, actions)

            elapsed = time.time() - start

            print(
                "polled {} devices in {:.2f}s".format(
                    len(devices),
                    elapsed
                )
            )

            time.sleep(max(0, POLL_INTERVAL - elapsed))

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Monitoring stopped.")


if __name__ == "__main__":
    main()

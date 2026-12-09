import json

from manager import FirewallEvent, SecurityEvent, SSHEvent, WebEvent

AUTH = "auth.log"
FIREWALL = "firewall.log"
WEB = "access.log"


class EventManager:
    def __init__(self):
        self.all_events = []

    def ssh(self):
        event_list = []
        try: 
            with open(AUTH, "r") as f:
                data = f.read()
            for line in data.splitlines():
                if not line.strip():
                    continue
                try:
                    event_list.append(SSHEvent.from_line(line))
                except (IndexError, ValueError):
                    print(f"Skipping bad line: {line}")
        except FileNotFoundError:
            print(f"File {AUTH} not found.")

        SSHEvent.failed_attempts(event_list)
        self.all_events.extend(event_list)

    def firewall(self):
        event_list = []
        try:
            with open(FIREWALL, "r") as f:
                data = f.read()
            for line in data.splitlines():
                if not line.strip():
                    continue
                try:
                    event_list.append(FirewallEvent.from_line(line))
                except (IndexError, ValueError):
                    print(f"Skipping bad line: {line}")

            FirewallEvent.failed_requests(event_list)
            self.all_events.extend(event_list)
        except FileNotFoundError:
            print(f"File {FIREWALL} not found.")

    def web(self):
        event_list = []
        try:
            with open(WEB, "r") as f:
                data = f.read()
            for line in data.splitlines():
                if not line.strip():
                    continue
                try:
                    event_list.append(WebEvent.from_line(line))
                except (IndexError, ValueError):
                    print(f"Skipping bad line: {line}")

            WebEvent.failed_requests(event_list)
            self.all_events.extend(event_list)

        except FileNotFoundError:
            print(f"File {WEB} not found.")

    def prepare(self):
        return sorted(self.all_events, key=lambda e: e.find_severity(), reverse=True)
    
    def show(self):
        data = self.prepare()

        for each in data:
            print(each)
        
    def save_to_json(self):
        data = self.prepare()
        json_data = []

        for each in data:
            json_data.append(each.to_dict())

        with open("file.json", "w") as f:
            json.dump(json_data, f, indent=4)

    def from_json(self):
        try:
            with open("file.json", "r") as f:
                data = json.load(f)
        except FileNotFoundError:
            print("file.json not found.")
            return []
        except json.JSONDecodeError:
            print("file.json is corrupted.")
            return []

        return [e for e in (SecurityEvent.from_dict(each) for each in data) if e is not None]


if __name__ == "__main__":
    manager = EventManager()
    manager.ssh()
    manager.firewall()
    manager.web()
    manager.show()
    manager.save_to_json()
    loaded = manager.from_json()
    print([e.to_dict() for e in loaded] == [e.to_dict() for e in manager.prepare()])


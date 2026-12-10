import json

from manager import FirewallEvent, SecurityEvent, SSHEvent, WebEvent

sources = [("auth.log", SSHEvent), ("firewall.log", FirewallEvent), ("access.log", WebEvent)]

class EventManager:
    def __init__(self):
        self.all_events = []

    def load(self, sources):
        for file, cls in sources:
            event_list = []
            try: 
                with open(file, "r") as f:
                    data = f.read()
            except FileNotFoundError:
                print(f"File {file} not found.")
                continue
            for line in data.splitlines():
                if not line.strip():
                    continue
                try:
                    event_list.append(cls.from_line(line))
                except (IndexError, ValueError):
                    print(f"Skipping bad line: {line}")
        
            cls.count_failures(event_list)
            self.all_events.extend(event_list)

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
    manager.load(sources)
    manager.show()
    manager.save_to_json()
    loaded = manager.from_json()
    print([e.to_dict() for e in loaded] == [e.to_dict() for e in manager.prepare()])


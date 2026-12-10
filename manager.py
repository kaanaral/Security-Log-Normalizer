import re


class SecurityEvent:
    registry = {}
    def __init__(self, timestamp, src_ip, event_type, count):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.event_type = event_type
        self.count = count

    @classmethod
    def count_failures(cls, event_list):
        raise NotImplementedError("All subclasses must define their own count_failures() function.")
    
    def find_severity(self):
        raise NotImplementedError("All subclasses must define their own find_severity() function.")

    def to_dict(self):
        raise NotImplementedError("All subclasses must define their own to_dict() function.")

    @classmethod
    def from_dict(cls, data):
        class_cls = cls.registry[data["event_type"]]
        return class_cls(**{k: v for k, v in data.items() if k != "event_type"})
            

class SSHEvent(SecurityEvent):
    def __init__(self, timestamp, src_ip, user, status, count):
        super().__init__(timestamp, src_ip, "ssh", count)
        self.user = user
        self.status = status
    
    def __str__(self):
        return f" - {self.timestamp:<24} | src_ip: {self.src_ip:<13} | type: {self.event_type:<8} | user:{self.user:<11} " \
        f"| status: {self.status:<27} | fails: {self.count:<7} | severity: {self.find_severity()}"
        
    @classmethod
    def from_line(cls, line: str):
        timestamp = "Unknown"
        user = "Unknown"
        ip = "Unknown"
        status = "Success"
        count = 0

        failed_words = ("Failed", "failed", "Fail", "fail")
        ip_pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
        timestamp_pattern = re.compile(r"(\d{1,2}\:\d{1,2}\:\d{1,2})")

        words = line.split(" ")
        for idx, word in enumerate(words):
            if re.match(ip_pattern, word):
                ip = word
            if re.match(timestamp_pattern, word):
                timestamp = word
            if word == "from":
                user = words[idx - 1]
            for w in failed_words:
                if w == word:
                    status = word

        return cls(timestamp, ip, user, status, count)

    @classmethod
    def count_failures(cls, event_list):
        ip_counter = {}

        for event in event_list:
            if event.status.lower() in ("fail", "failed"):
                ip = event.src_ip
                # Search ip If exists, add 1 to its count(value)
                # else start ip's value from 0 and add 1
                ip_counter[ip] = ip_counter.get(ip, 0) + 1
                event.count = ip_counter[ip]
            else:
                event.count = 0

    def find_severity(self):
        if self.count in range(4, 7):
            return 3.5
        elif self.count in range(7, 10):
            return 7
        elif self.count >= 10:
            return 10
        return 0

    def to_dict(self):
        return {
            "event_type": self.event_type,
            "timestamp": self.timestamp, 
            "src_ip": self.src_ip,
            "user": self.user, 
            "status": self.status,
            "count": self.count
        }

class FirewallEvent(SecurityEvent):
    def __init__(
        self,
        timestamp,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        action,
        stream,
        count
    ):
        super().__init__(timestamp, src_ip, "firewall", count)
        self.src_port = src_port
        self.dst_port = dst_port
        self.dst_ip = dst_ip
        self.action = action
        self.stream = stream

    def __str__(self):
        return f" - {self.timestamp:<25}| src_ip: {self.src_ip:<14}| type: {self.event_type:<7} | src_port: {self.src_port:<7}| dst_ip: {self.dst_ip:<28}| dst_port: {self.dst_port:<5}" \
        f"| stream: {self.stream} | status: {self.action}| Fails: {self.count:<3}| severity: {self.find_severity()}"
    
    @classmethod
    def from_line(cls, line: str):
        ip_port_pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\:\d{1,5})")
        timestamp_pattern = re.compile(
            r"(\d{4,4}-\d{1,2}-\d{1,2}T\d{1,2}:\d{1,2}:\d{1,2}\+\d{1,2}:\d{1,2})"
        )
        src_ip = "Unknown"
        src_port = "Unknown"
        dst_ip = "Unknown"
        dst_port = "Unknown"
        timestamp = "Unknown"
        stream = "Unknown"
        action = "Unknown"
        count = 0
        is_dst = False
        words = line.split(" ")
        for idx, word in enumerate(words):
            if re.match(ip_port_pattern, word):
                ip_and_port = word.split(":")
                if not is_dst:
                    src_ip = ip_and_port[0]
                    src_port = ip_and_port[1]
                    is_dst = True
                else:
                    dst_ip = ip_and_port[0]
                    dst_port = ip_and_port[1]
            if re.match("fw-edge-01", word):
                action = words[idx + 1]
                stream = words[idx + 2]
            if re.match(timestamp_pattern, word):
                timestamp = word

        return cls(
            timestamp,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            action,
            stream,
            count
        )

    @classmethod
    def count_failures(cls, event_list):
        ip_counter = {}
        for event in event_list:
            if event.action in ("DROP", "DENY"):
                ip = event.src_ip
                # Search source ip if exists, add 1 to its count(value)
                # else start ip's value from 0 and add 1
                ip_counter[ip] = ip_counter.get(ip, 0) + 1
                event.count = ip_counter[ip]
            else:
                event.count = 0

    def find_severity(self):
        score = 0
        if self.src_port in ("4444", "1234", "6666") or self.dst_port in ("21", "22", "23", "3389", "445"):
            score += 2.5
        if self.count in range(2, 5):
            score += 3.5
        elif self.count in range(5, 10):
            score += 5
        elif self.count >= 10:
            score += 7.5

        return score

    def to_dict(self):
            return {
                "event_type": self.event_type,
                "timestamp": self.timestamp, 
                "src_ip": self.src_ip,
                "src_port": self.src_port,
                "dst_ip": self.dst_ip,
                "dst_port": self.dst_port,
                "stream": self.stream, 
                "action": self.action,
                "count": self.count
            }
    
class WebEvent(SecurityEvent):
    def __init__(
        self,
        timestamp,
        src_ip,
        status,
        method,
        endpoint,
        user_agent,
        count
    ):
        super().__init__(timestamp, src_ip, "web", count)
        self.status = status
        self.method = method
        self.endpoint = endpoint
        self.user_agent = user_agent

    def __str__(self):
        return f" - {self.timestamp:<24} | src_ip: {self.src_ip:<13} | type: {self.event_type:<8} | method: {self.method:<8} | endpoint: {self.endpoint:<25} "\
        f"| status: {self.status:<6} | User-agent: {self.user_agent} | Fails: {self.count} | severity: {self.find_severity()}"

    @classmethod
    def from_line(cls, line: str):
        ip_pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
        status = "Unknown"
        method = "Unknown"
        endpoint = "Unknown"
        timestamp = "Unknown"
        src_ip = "Unknown"
        user_agent = "Unknown"
        count = 0
        words = line.split(" ")
        for idx, word in enumerate(words):
            if re.match(ip_pattern, word):
                src_ip = word
            if re.search(r"\[", word):
                timestamp = word.strip("[]")
            if re.search("HTTP", word):
                status = words[idx + 1]


        pieces = re.findall(r'"([^"]*)"', line)
        try:
            method, endpoint, _ = pieces[0].split(" ")
            user_agent = pieces[-1]
        except (IndexError, ValueError):
            method = "Unknown"
            endpoint = "Unknown"
            user_agent = "Unknown"

        return cls(
            timestamp, src_ip, status, method, endpoint, user_agent, count
        )

    @classmethod
    def count_failures(cls, event_list):
        ip_counter = {}
        for event in event_list:
            if event.status in ("403", "401", "405", "429"):
                ip = event.src_ip
                # Search source ip if exists, add 1 to its count(value)
                # else start ip's value from 0 and add 1
                ip_counter[ip] = ip_counter.get(ip, 0) + 1
                event.count = ip_counter[ip]
            else:
                event.count = 0

    def find_severity(self):
        score = 0
        if self.user_agent in ("python-requests/2.31.0", "curl/8.5.0"):
            score += 2.5
        if self.count in range(2, 5):
            score += 3.5
        elif self.count in range(5, 10):
            score += 5
        elif self.count >= 10:
            score += 7.5
        return score

    def to_dict(self):
            return {
                "event_type": self.event_type,
                "timestamp": self.timestamp, 
                "src_ip": self.src_ip,
                "user_agent": self.user_agent, 
                "status": self.status,
                "method": self.method,
                "endpoint": self.endpoint,
                "count": self.count,
            }
SecurityEvent.registry = {
    "ssh": SSHEvent,
    "firewall": FirewallEvent,
    "web": WebEvent
}

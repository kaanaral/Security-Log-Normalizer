import re


class SecurityEvent:
    registry = {}
    def __init__(self, timestamp, src_ip, event_type, count):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.event_type = event_type
        self.count = count

    def is_failure(self):
        raise NotImplementedError("Subclasses must deifne is_failure().")
    @classmethod
    def count_failures(cls, event_list):
        ip_counter = {}

        for event in event_list:
            if event.is_failure():
                ip = event.src_ip
                # Search ip If exists, add 1 to its count(value)
                # else start ip's value from 0 and add 1
                ip_counter[ip] = ip_counter.get(ip, 0) + 1
                event.count = ip_counter[ip]
            else:
                event.count = 0
    
    def find_severity(self):
        raise NotImplementedError("Subclasses must define find_severity()")

    def to_dict(self):
        raise NotImplementedError("Subclasses must define to_dict()")

    @classmethod
    def from_dict(cls, data):
        class_cls = cls.registry[data["event_type"]]
        return class_cls(**{k: v for k, v in data.items() if k != "event_type"})
            

class SSHEvent(SecurityEvent):
    def __init__(self, timestamp, src_ip, user, status, count, auth):
        super().__init__(timestamp, src_ip, "ssh", count)
        self.user = user
        self.status = status
        self.auth = auth
    
    def __str__(self):
        return f" - {self.timestamp:<24} | src_ip: {self.src_ip:<13} | type: {self.event_type:<8} | user:{self.user:<11} " \
        f"| status: {self.status:<27} | fails: {self.count:<7} | authentication: {self.auth} | severity: {self.find_severity()}"
        
    @classmethod
    def from_line(cls, line: str):
        pattern = re.compile(
            r"(?P<date>[A-Za-z]{3} \d{1,2} \d{1,2}:\d{1,2}:\d{1,2}) auth-server sshd\[\d{1,4}\]: "
            r"(?P<status>[A-Za-z]+) (?P<auth>[A-Za-z]+) for (?:invalid user )?(?P<user>\S+) "
            r"from (?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
            )
        
        count = 0

        m = pattern.match(line)

        if not m:
            raise ValueError
        timestamp = m.group("date")
        ip = m.group("ip")
        user = m.group("user")
        status = m.group("status")
        auth = m.group("auth")

        return cls(timestamp, ip, user, status, count, auth)

    def is_failure(self):
        return self.status.lower() in ("fail", "failed")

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
            "count": self.count,
            "auth" : self.auth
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
        pattern = re.compile(
            r"(?P<date>\d{4}-\d{1,2}-\d{1,2}T\d{1,2}:\d{1,2}:\d{1,2}\+\d{1,2}:\d{1,2}) "
            r"fw-edge-\d{1,2} (?P<action>[A-Z]+) (?P<stream>[A-Z]+)"
            r" (?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?P<src_port>\d{1,5}) -> (?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?P<dst_port>\d{1,5}) len=\d+"
            )
        
        count = 0
        
        m = pattern.match(line)
        if not m:
            raise ValueError
        
        timestamp = m.group("date")
        src_ip = m.group("src_ip")
        src_port = m.group("src_port")
        dst_ip = m.group("dst_ip")
        dst_port = m.group("dst_port")
        action = m.group("action")
        stream = m.group("stream")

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

    def is_failure(self):
        return self.action in ("DROP", "DENY")
    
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
        return f" - {self.timestamp:<24} | ip: {self.src_ip:<13} | type: {self.event_type:<8} | method: {self.method:<8} | endpoint: {self.endpoint:<25} "\
        f"| status: {self.status:<6} | User-agent: {self.user_agent} | Fails: {self.count} | severity: {self.find_severity()}"

    @classmethod
    def from_line(cls, line: str):
        pattern = re.compile(
            r"(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}) - - "
            r"\[(?P<date>\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} \+\d{4})\] "
            r"\"(?P<method>[A-Za-z]+) (?P<endpoint>\S+) HTTP/[\d.]+\" (?P<status>\d{3}) "
            r"\d+ \d+ms \"(?P<user_agent>\S+)\""
            )

        count = 0

        m = pattern.match(line)

        if not m:
            raise ValueError
        timestamp = m.group("date")
        src_ip = m.group("ip")
        status = m.group("status")
        method = m.group("method")
        endpoint = m.group("endpoint")
        user_agent = m.group("user_agent")

        return cls(
            timestamp, src_ip, status, method, endpoint, user_agent, count
        )

    def is_failure(self):
        return self.status in ("403", "401", "405", "404", "429")
    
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

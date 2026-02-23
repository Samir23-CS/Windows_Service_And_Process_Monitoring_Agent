import psutil
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Dict


# -------------------------------------------------
# Process Data Model
# -------------------------------------------------
@dataclass
class ProcessObject:
    pid: int
    ppid: int
    name: str
    exe_path: str
    command_line: str
    username: str
    creation_time: Optional[datetime]
    risk_score: int = 0
    risk_flags: List[str] = field(default_factory=list)
    file_hash: Optional[str] = None
    signature_status: Optional[str] = None


# -------------------------------------------------
# Process Monitor
# -------------------------------------------------
class ProcessMonitor:

    def __init__(self, debug: bool = False, simulate_parent: bool = False):
        self.process_list: List[ProcessObject] = []
        self.process_map: Dict[int, ProcessObject] = {}
        self.debug = debug
        self.simulate_parent = simulate_parent

    # -------------------------------------------------
    # Enumerate Running Processes
    # -------------------------------------------------
    def enumerate_processes(self) -> List[ProcessObject]:

        processes: List[ProcessObject] = []

        for proc in psutil.process_iter(
            ['pid', 'ppid', 'name', 'exe', 'cmdline', 'username', 'create_time']
        ):
            try:
                pid = proc.info.get('pid')
                ppid = proc.info.get('ppid')
                name = (proc.info.get('name') or "").strip()
                exe_path = (proc.info.get('exe') or "").strip()
                cmdline_list = proc.info.get('cmdline') or []
                username = (proc.info.get('username') or "").strip()
                create_time = proc.info.get('create_time')

                # Normalize safely
                command_line = " ".join(cmdline_list) if isinstance(cmdline_list, list) else ""
                creation_time = (
                    datetime.fromtimestamp(create_time)
                    if create_time else None
                )

                process_obj = ProcessObject(
                    pid=pid,
                    ppid=ppid,
                    name=name,
                    exe_path=exe_path,
                    command_line=command_line,
                    username=username,
                    creation_time=creation_time
                )

                processes.append(process_obj)

            except (psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    ValueError,
                    OSError):
                continue

        # Store internally
        self.process_list = processes

        # Build fast PID lookup map
        self.process_map = {proc.pid: proc for proc in processes}

        if self.debug:
            self._debug_parent_mapping()

        return processes

    # -------------------------------------------------
    # Fast Parent Lookup
    # -------------------------------------------------
    def get_process_by_pid(self, pid: int) -> Optional[ProcessObject]:
        return self.process_map.get(pid)

    # -------------------------------------------------
    # Get Parent For Risk Analysis
    # -------------------------------------------------
    def get_parent_for_analysis(self, process: ProcessObject) -> Optional[ProcessObject]:

        # Simulation mode (for testing parent-child detection)
        if self.simulate_parent and process.name.lower() == "powershell.exe":

            dummy_parent = ProcessObject(
                pid=9999,
                ppid=0,
                name="winword.exe",
                exe_path="",
                command_line="",
                username="",
                creation_time=None
            )

            return dummy_parent

        return self.get_process_by_pid(process.ppid)

    # -------------------------------------------------
    # Build Parent → Children Tree
    # -------------------------------------------------
    def build_process_tree(self) -> Dict[int, List[int]]:

        tree: Dict[int, List[int]] = {}

        for process in self.process_list:
            tree.setdefault(process.ppid, []).append(process.pid)

        return tree

    # -------------------------------------------------
    # Debug Parent Mapping
    # -------------------------------------------------
    def _debug_parent_mapping(self):

        print("\n[DEBUG] Parent-Child Mapping:")

        for proc in self.process_list:
            parent = self.get_parent_for_analysis(proc)

            if parent:
                print(f"{proc.name} (PID {proc.pid}) parent = {parent.name}")
            else:
                print(f"{proc.name} (PID {proc.pid}) parent = UNKNOWN")

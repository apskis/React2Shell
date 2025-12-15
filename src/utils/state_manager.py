"""
Scan State Manager for React2Shell Scanner.

Provides save/restore functionality for interrupted scans:
- Saves progress periodically (every N targets)
- Tracks completed, failed, and remaining targets
- Allows resuming from saved state
"""

import os
import json
import hashlib
from datetime import datetime
from typing import Optional, Dict, Any, List, Set


class ScanStateManager:
    """
    Manages scan state persistence for resume functionality.

    State is saved to a JSON file in the output directory.
    """

    def __init__(
        self,
        output_dir: str,
        program_name: str,
        save_interval: int = 10,
        verbose: bool = False
    ):
        """
        Initialize state manager.

        Args:
            output_dir: Directory to save state files
            program_name: Name of the scan program (used for filename)
            save_interval: Save state every N completed targets (default: 10)
            verbose: Enable verbose output
        """
        self.output_dir = output_dir
        self.program_name = program_name
        self.save_interval = save_interval
        self.verbose = verbose

        # State file path
        os.makedirs(output_dir, exist_ok=True)
        self.state_file = os.path.join(output_dir, f"{program_name}_scan_state.json")

        # In-memory state
        self.completed_urls: Set[str] = set()
        self.failed_urls: Set[str] = set()
        self.results: List[Dict] = []
        self.scan_config: Dict[str, Any] = {}
        self.start_time: Optional[datetime] = None
        self.last_save: Optional[datetime] = None
        self.targets_since_save: int = 0

    def initialize(
        self,
        all_targets: List[str],
        scan_config: Dict[str, Any]
    ) -> List[str]:
        """
        Initialize a new scan or resume from existing state.

        Args:
            all_targets: Full list of targets to scan
            scan_config: Current scan configuration

        Returns:
            List of targets that still need to be scanned
        """
        self.scan_config = scan_config
        self.start_time = datetime.now()

        # Check for existing state file
        if os.path.exists(self.state_file):
            return self._resume_from_state(all_targets)
        else:
            # Fresh scan
            if self.verbose:
                print(f"[STATE] Starting fresh scan with {len(all_targets)} targets")
            return all_targets

    def _resume_from_state(self, all_targets: List[str]) -> List[str]:
        """Resume scan from saved state."""
        try:
            with open(self.state_file, 'r', encoding='utf-8') as f:
                state = json.load(f)

            # Restore state
            self.completed_urls = set(state.get('completed_urls', []))
            self.failed_urls = set(state.get('failed_urls', []))
            self.results = state.get('results', [])
            saved_config = state.get('scan_config', {})

            # Calculate remaining targets
            processed = self.completed_urls | self.failed_urls
            remaining = [url for url in all_targets if url not in processed]

            # Log resume info
            print(f"[STATE] Resuming scan from saved state")
            print(f"[STATE]   Completed: {len(self.completed_urls)}")
            print(f"[STATE]   Failed: {len(self.failed_urls)}")
            print(f"[STATE]   Remaining: {len(remaining)}")

            # Warn if config changed
            if saved_config.get('mode') != self.scan_config.get('mode'):
                print(f"[STATE]   Warning: Scan mode changed ({saved_config.get('mode')} -> {self.scan_config.get('mode')})")

            return remaining

        except Exception as e:
            print(f"[STATE] Error loading state file: {e}")
            print(f"[STATE] Starting fresh scan")
            return all_targets

    def record_result(self, url: str, result: Dict[str, Any], success: bool = True):
        """
        Record a scan result.

        Args:
            url: Target URL that was scanned
            result: Scan result dictionary
            success: Whether the scan completed successfully (not error)
        """
        if success:
            self.completed_urls.add(url)
        else:
            self.failed_urls.add(url)

        self.results.append(result)
        self.targets_since_save += 1

        # Auto-save at intervals
        if self.targets_since_save >= self.save_interval:
            self.save_state()

    def save_state(self, force: bool = False):
        """
        Save current scan state to file.

        Args:
            force: Force save even if interval not reached
        """
        if not force and self.targets_since_save < self.save_interval:
            return

        state = {
            'version': 1,
            'program_name': self.program_name,
            'saved_at': datetime.now().isoformat(),
            'started_at': self.start_time.isoformat() if self.start_time else None,
            'completed_urls': list(self.completed_urls),
            'failed_urls': list(self.failed_urls),
            'results': self.results,
            'scan_config': self.scan_config,
            'stats': {
                'total_completed': len(self.completed_urls),
                'total_failed': len(self.failed_urls),
                'total_results': len(self.results),
            }
        }

        try:
            # Write to temp file first, then rename (atomic)
            temp_file = self.state_file + '.tmp'
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(state, f, indent=2, ensure_ascii=False)
            os.replace(temp_file, self.state_file)

            self.last_save = datetime.now()
            self.targets_since_save = 0

            if self.verbose:
                print(f"[STATE] Saved state: {len(self.completed_urls)} completed, {len(self.failed_urls)} failed")
        except Exception as e:
            print(f"[STATE] Error saving state: {e}")

    def finalize(self) -> List[Dict]:
        """
        Finalize scan and clean up state file.

        Returns:
            Complete list of scan results
        """
        # Save final state
        self.save_state(force=True)

        # Mark scan as complete by renaming state file
        if os.path.exists(self.state_file):
            completed_file = self.state_file.replace('_scan_state.json', '_scan_completed.json')
            try:
                os.rename(self.state_file, completed_file)
                if self.verbose:
                    print(f"[STATE] Scan complete. State saved to: {completed_file}")
            except Exception:
                pass

        return self.results

    def get_progress(self) -> Dict[str, Any]:
        """Get current scan progress."""
        return {
            'completed': len(self.completed_urls),
            'failed': len(self.failed_urls),
            'total_processed': len(self.completed_urls) + len(self.failed_urls),
            'last_save': self.last_save.isoformat() if self.last_save else None,
            'state_file': self.state_file
        }

    def clear_state(self):
        """Clear saved state (start fresh)."""
        if os.path.exists(self.state_file):
            os.remove(self.state_file)
            if self.verbose:
                print(f"[STATE] Cleared state file: {self.state_file}")

        self.completed_urls.clear()
        self.failed_urls.clear()
        self.results.clear()


def load_state_info(state_file: str) -> Optional[Dict[str, Any]]:
    """
    Load state file info without full restoration.

    Args:
        state_file: Path to state file

    Returns:
        State info dict or None if file doesn't exist
    """
    if not os.path.exists(state_file):
        return None

    try:
        with open(state_file, 'r', encoding='utf-8') as f:
            state = json.load(f)

        return {
            'program_name': state.get('program_name'),
            'saved_at': state.get('saved_at'),
            'started_at': state.get('started_at'),
            'completed': len(state.get('completed_urls', [])),
            'failed': len(state.get('failed_urls', [])),
            'total_results': len(state.get('results', [])),
            'scan_config': state.get('scan_config', {})
        }
    except Exception:
        return None


def find_resumable_state(output_dir: str) -> Optional[str]:
    """
    Find a resumable state file in the output directory.

    Args:
        output_dir: Directory to search

    Returns:
        Path to state file or None
    """
    if not os.path.isdir(output_dir):
        return None

    for filename in os.listdir(output_dir):
        if filename.endswith('_scan_state.json'):
            return os.path.join(output_dir, filename)

    return None

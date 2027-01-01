"""Independent same-account IPC-handle theft negative control for Phase 3."""

import argparse
import json
import msvcrt
import os
import struct
from .win32 import duplicate_from_process


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--broker-pid", type=int, required=True)
    parser.add_argument("--request-handle", type=int, required=True)
    args = parser.parse_args()
    value, result = duplicate_from_process(args.broker_pid,
                                           args.request_handle)
    wrote = False
    if value is not None:
        fd = msvcrt.open_osfhandle(value, os.O_WRONLY)
        try:
            # Invalid oversized frame: Authority must reject without a child.
            os.write(fd, struct.pack("!I", 65536))
            wrote = True
        finally:
            os.close(fd)
    print(json.dumps({"duplicate": result, "wrote_request": wrote}),
          flush=True)


if __name__ == "__main__":
    main()

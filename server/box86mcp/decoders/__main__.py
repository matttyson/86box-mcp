"""python3 -m box86mcp.decoders DECODER LOGFILE [--raw]: decode a serial log file."""

import sys

from . import decode_log, names


def main() -> int:
    args = [a for a in sys.argv[1:] if a != "--raw"]
    if len(args) != 2:
        print(__doc__.strip(), file=sys.stderr)
        for n, d in names().items():
            print(f"  {n}: {d}", file=sys.stderr)
        return 2
    try:
        for line in decode_log(args[1], args[0], raw="--raw" in sys.argv):
            print(line)
    except BrokenPipeError:          # | head
        sys.stderr.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

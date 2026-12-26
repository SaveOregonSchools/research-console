"""Select reviewed modules shipped with this Research Console release."""

import argparse
from pathlib import Path
import sys


def main(argv=None, *, catalog=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--expanded", action="store_true",
                        help="use the separately selected expanded report catalog")
    parser.add_argument("--root", required=True, type=Path,
                        help="absolute local module configuration directory")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create a new empty module directory")
    commands.add_parser("status", help="show bundled modules and local installation state")
    install = commands.add_parser("install", help="install and enable an exact bundled version")
    install.add_argument("module")
    install.add_argument("version")
    for action in ("enable", "disable"):
        commands.add_parser(action, help=f"{action} an installed module").add_argument("module")
    args = parser.parse_args(argv)

    from research_console.module_registry import Registry
    if catalog is None:
        from research_console.module_bundles import BUNDLED, EXPANDED
        catalog = EXPANDED if args.expanded else BUNDLED
    elif args.expanded:
        raise ValueError("Select only one catalog")

    try:
        registry = Registry(args.root, catalog)
        if args.command == "init":
            registry.initialize()
            print("Created an empty module directory.")
            return 0
        if args.command == "status":
            if not args.root.is_dir():
                raise ValueError("Module directory missing")
            items = registry.status()
        elif args.command == "install":
            items = (registry.install(args.module, args.version),)
        elif args.command == "enable":
            items = (registry.enable(args.module),)
        else:
            items = (registry.disable(args.module),)
    except OSError:
        print("Cannot access the module directory safely. Check its path and permissions.", file=sys.stderr)
        return 1
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not items:
        print("This release has no bundled modules.")
    for item in items:
        module = item.module
        print(f"{module.module_id}  {module.version}  {item.state}  "
              f"grant={module.grant}  tools={','.join(module.tools)}")
    return int(any(item.state in ("invalid", "incompatible") for item in items))


if __name__ == "__main__":
    if not sys.flags.isolated:
        raise SystemExit("Run with the Research Console Python environment and -I -B.")
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
    raise SystemExit(main())

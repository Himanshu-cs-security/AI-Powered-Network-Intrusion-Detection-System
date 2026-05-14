"""
main.py — Application Entry Point
AI-Powered Network Intrusion Detection System

Usage:
    python main.py                    # Start with defaults (demo mode, port 5000)
    python main.py --port 8080        # Custom port
    python main.py --debug            # Enable Flask debug mode
    python main.py --train            # Train model then start server
    python main.py --interface Wi-Fi  # Live capture on specific interface
"""

import argparse
import sys
from pathlib import Path

# ── Ensure project root is on path ─────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))

from config import config
from logger import get_module_logger

log = get_module_logger("main")


def parse_args():
    parser = argparse.ArgumentParser(
        description="NetGuard — AI-Powered Network Intrusion Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                         Start dashboard (demo mode)
  python main.py --train                 Train model first, then start
  python main.py --interface eth0        Live capture on eth0 (requires admin)
  python main.py --port 8080 --debug     Run on port 8080 with debug logging
        """
    )
    parser.add_argument("--port",      type=int,  default=config.PORT, help="HTTP server port (default: 5000)")
    parser.add_argument("--host",      type=str,  default=config.HOST, help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--debug",     action="store_true", help="Enable Flask debug mode")
    parser.add_argument("--train",     action="store_true", help="Train ML model before starting")
    parser.add_argument("--interface", type=str,  default="", help="Network interface for live capture")
    parser.add_argument("--live",      action="store_true", help="Use live packet capture (requires admin)")
    parser.add_argument("--no-demo",   action="store_true", help="Don't auto-start demo mode")
    return parser.parse_args()


def print_banner():
    banner = f"""
==========================================================

    🛡️  NetGuard: AI Network Intrusion Detection          
                   System  •  v{config.VERSION:<5}                    

==========================================================
  Dashboard  :  http://localhost:{config.PORT:<5}                  
  Credentials:  admin / admin123                          
  Mode       :  Demo (synthetic traffic)                  
  ML Models  :  Random Forest + Isolation Forest          
==========================================================
"""
    print(banner)


def main():
    args = parse_args()

    # Apply CLI overrides
    config.PORT  = args.port
    config.HOST  = args.host
    config.DEBUG = args.debug or config.DEBUG
    if args.interface:
        config.CAPTURE_INTERFACE = args.interface

    print_banner()

    # ── Optional model training ────────────────────────────────────────────────
    if args.train:
        log.info("Training ML models before starting server...")
        try:
            from train_model import train
            metrics = train(n_samples=20_000, verbose=True)
            log.info("Training complete. Accuracy: %.2f%%", metrics["accuracy"] * 100)
        except Exception as exc:
            log.error("Training failed: %s — continuing without trained model.", exc)

    # ── Start Flask-SocketIO app ───────────────────────────────────────────────
    from app import create_app, socketio, packet_sniffer

    # If live mode requested, override demo start in create_app
    if args.live:
        config.DEMO_MODE = False

    app = create_app()

    if args.live:
        # Restart sniffer in live mode (create_app starts demo)
        if packet_sniffer.is_running:
            packet_sniffer.stop()
        packet_sniffer.start(mode="live", interface=args.interface or config.CAPTURE_INTERFACE)
        log.info("Live capture mode active on interface: %s", args.interface or "auto")

    log.info("Starting server at http://%s:%s  [debug=%s]", args.host, args.port, args.debug)

    socketio.run(
        app,
        host=args.host,
        port=args.port,
        debug=args.debug,
        use_reloader=False,   # reloader conflicts with background threads
        log_output=args.debug,
        allow_unsafe_werkzeug=True,
    )


if __name__ == "__main__":
    main()

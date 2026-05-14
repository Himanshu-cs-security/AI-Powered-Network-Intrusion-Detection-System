import threading
import time
import webbrowser
import sys
from app import create_app, socketio
from config import config

def start_server():
    """Run the Flask/SocketIO server in a daemon thread."""
    app = create_app()
    # Run silently on the specified port
    socketio.run(app, host=config.HOST, port=config.PORT, debug=False, use_reloader=False)

def main():
    print("Starting NetGuard server...")
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    
    # Give the server a moment to bind to the port
    time.sleep(1.5)
    
    url = f"http://127.0.0.1:{config.PORT}"
    print(f"Launching NetGuard UI at {url}...")
    webbrowser.open_new(url)
    
    print("NetGuard is running! Close this window or press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        sys.exit(0)

if __name__ == "__main__":
    main()

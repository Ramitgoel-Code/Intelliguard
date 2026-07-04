"""
IntelliGuard - AI-Powered Intrusion Detection System
Main Application Entry Point
"""

import os
import sys
import threading
import time
import argparse
from colorama import init, Fore, Style

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}
  ██╗███╗   ██╗████████╗███████╗██╗     ██╗     ██╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
  ██║████╗  ██║╚══██╔══╝██╔════╝██║     ██║     ██║██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
  ██║██╔██╗ ██║   ██║   █████╗  ██║     ██║     ██║██║  ███╗██║   ██║███████║██████╔╝██║  ██║
  ██║██║╚██╗██║   ██║   ██╔══╝  ██║     ██║     ██║██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
  ██║██║ ╚████║   ██║   ███████╗███████╗███████╗██║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝╚══════╝╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ 
{Style.RESET_ALL}
{Fore.GREEN}  AI-Powered Intrusion Detection System v1.0{Style.RESET_ALL}
{Fore.YELLOW}  ─────────────────────────────────────────────{Style.RESET_ALL}
"""

def main():
    print(BANNER)
    
    parser = argparse.ArgumentParser(description='IntelliGuard IDS')
    parser.add_argument('--host', default='127.0.0.1', help='Host to run on (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=5000, help='Port to run on (default: 5000)')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    parser.add_argument('--train', action='store_true', help='Retrain AI model before starting')
    parser.add_argument('--simulate', action='store_true', default=True, help='Simulate network traffic (default: True)')
    args = parser.parse_args()

    # Train model if requested or if no model exists
    from backend.ml_engine import MLEngine
    engine = MLEngine()
    
    model_path = os.path.join('models', 'ids_model.joblib')
    if args.train or not os.path.exists(model_path):
        print(f"{Fore.YELLOW}[*] Training AI model...{Style.RESET_ALL}")
        engine.train()
        print(f"{Fore.GREEN}[+] Model trained and saved!{Style.RESET_ALL}")
    else:
        print(f"{Fore.GREEN}[+] Loading existing AI model...{Style.RESET_ALL}")
        engine.load()

    print(f"{Fore.CYAN}[*] Starting IntelliGuard server on http://{args.host}:{args.port}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Open your browser and navigate to: http://{args.host}:{args.port}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}[*] Press CTRL+C to stop{Style.RESET_ALL}\n")

    from backend.server import create_app
    app, socketio = create_app(engine, simulate=args.simulate)
    
    socketio.run(app, host=args.host, port=args.port, debug=args.debug)

if __name__ == '__main__':
    main()

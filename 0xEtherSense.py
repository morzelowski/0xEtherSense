"""
0xEtherSense - Smart Contract Security Analysis Tool

Provides real-time blockchain monitoring, anomaly detection, and hybrid
static/dynamic analysis of Ethereum smart contracts on Sepolia testnet.
"""

import sys
import time
import os
from collections import Counter, deque
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.rule import Rule
from rich import box
from web3 import Web3
import subprocess
import requests
import json
import argparse

# ==========================================================================
# Default Configuration
# ==========================================================================
# These values are used when config.json is absent or a parameter is missing.

# Node connection settings
NODE_URL = "https://ethereum-sepolia-rpc.publicnode.com"
ETHERSCAN_API_KEY = "..."

# Statistics (EWMA - Exponentially Weighted Moving Average)
ANALYSIS_WINDOW = 20        # Number of blocks used for historical statistics
ALPHA = 0.3                 # EWMA smoothing factor (0-1; higher = faster reaction)

# Alert 1: Failed Transactions (Reverts)
REVERT_NUMER = 2            # Minimum reverted transactions from one sender to trigger alert

# Alert 2: Gas Price Anomaly (Front-Running Detection)
GAS_PRICE_BLOCK_MULT = 3.0  # Multiplier: tx gas price vs. block average
GAS_PRICE_EWMA_MULT = 1.5   # Multiplier: tx gas price vs. historical EWMA

# Alert 3: High Frequency / Spam Detection
ACTIVITY_HISTORY_LEN = 10   # Block window for tracking address activity
HIGH_FREQ_TX_THRESHOLD = 5  # Transactions in window to flag as spam/bot

# Alert 4: Reentrancy (Event Loop Detection)
REENTRANCY_MIN_LOGS = 4     # Minimum logs in a transaction to evaluate
REENTRANCY_REPEAT_THRESHOLD = 9  # Repeated event count to raise alarm

# Alert 5: DoS & Gas Anomalies
DOS_LIMIT_MULTIPLIER = 10   # Multiplier for gas limit vs. average usage
DOS_LIMIT_MIN = 8_000_000   # Hard floor for gas limit threshold
DOS_USAGE_MULTIPLIER = 5    # Multiplier for gas usage vs. average usage
DOS_USAGE_MIN = 1_000_000   # Hard floor for gas usage threshold

# ==========================================================================
# Configuration Override (from config.json)
# ==========================================================================

CONFIG_FILE = "config.json"

if os.path.exists(CONFIG_FILE):
    try:
        with open(CONFIG_FILE, 'r') as f:
            file_config = json.load(f)
            
        print(f"[INFO] Found {CONFIG_FILE}. Overriding parameters:")
        
        for key, value in file_config.items():
            # Only override uppercase global constants to prevent code injection
            if key in globals() and key.isupper():
                old_val = globals()[key]
                globals()[key] = value
                print(f"  └─ {key}: {old_val} -> {value}")
            else:
                print(f"  └─ [Ignored] Unknown parameter: {key}")
                
        print("-" * 40)
        
    except Exception as e:
        print(f"[ERROR] Failed to load {CONFIG_FILE}: {e}")

# ==========================================================================
# Main Application Class
# ==========================================================================

class BlockchainSecurityTool:
    """Core application class for blockchain security monitoring and analysis.

    Provides five operational modes:
        1. Live contract detection and bytecode capture
        2. Block statistics monitoring with anomaly alerts
        3. Live contract scanning (DAST via Mythril)
        4. Targeted contract/transaction analysis (hybrid SAST+DAST)
        5. Batch scanning of locally stored contracts
    """

    def __init__(self):
        """Initialize the tool with a Rich console and Web3 provider."""
        self.console = Console()
        self.w3 = Web3(Web3.HTTPProvider(NODE_URL))
        self.connected = False

    def check_connection(self):
        """Verify connectivity to the Ethereum node and display status."""
        with self.console.status(f"[bold green]Connecting to node {NODE_URL}...", spinner="dots"):
            self.connected = self.w3.is_connected()
        
        if self.connected:
            self.console.print(f"[bold green]✓ Connected to node:[/bold green] {NODE_URL}")
            try:
                block_number = self.w3.eth.block_number
                self.console.print(f"[green]Current block:[/green] {block_number}")
            except Exception as e:
                self.console.print(f"[yellow]Warning:[/yellow] Could not fetch block number: {e}")
        else:
            self.console.print(f"[bold red]✗ Connection failed:[/bold red] {NODE_URL}")
            self.console.print("[dim]Ensure the node is active and the URL is correct.[/dim]")

    def print_header(self):
        """Clear the screen and display the application header with connection status."""
        self.console.clear()
        title = "[bold magenta]0xEtherSense[/bold magenta]\n[dim]Smart Contract Security Analysis Tool[/dim]"
        self.console.print(Panel(title, style="cyan", box=box.ROUNDED))
        if self.connected:
             self.console.print(f"[bold green]● ONLINE[/bold green] | Node: {NODE_URL}", justify="right")
        else:
             self.console.print(f"[bold red]● OFFLINE[/bold red] | Node: {NODE_URL}", justify="right")
        self.console.print("\n")

    def show_menu(self):
        """Render the interactive main menu."""
        table = Table(title="Main Menu", box=box.SIMPLE_HEAD)

        table.add_column("ID", style="cyan", no_wrap=True)
        table.add_column("Option", style="white")
        table.add_column("Description", style="dim")

        table.add_row("1", "Detect live contracts", "Monitor blocks and save new contract bytecode")
        table.add_row("2", "Block & transaction analysis", "Metrics + Alert System (Live)")
        table.add_row("3", "Scan contracts live", "Real-time DAST scanning (Mythril)")
        table.add_row("4", "Scan contract (address)", "Hybrid analysis of a specific target")
        table.add_row("5", "Scan contracts from folder", "Batch static & dynamic analysis")
        table.add_row("6", "Exit", "Quit the program")

        self.console.print(table)

    # ------------------------------------------------------------------
    # Statistical Helper Methods
    # ------------------------------------------------------------------

    def _calculate_ewma(self, data: list, alpha: float = 0.3) -> float:
        """Compute the Exponentially Weighted Moving Average for a data series.

        Args:
            data: List of numeric values ordered chronologically.
            alpha: Smoothing factor between 0 and 1.

        Returns:
            The EWMA value, or 0.0 if the input is empty.
        """
        if not data: return 0.0
        ewma = data[0]
        for Y_t in data[1:]:
            ewma = alpha * Y_t + (1 - alpha) * ewma
        return ewma

    def _calculate_percentile_rank(self, history: list, current_value: float) -> float:
        """Calculate the percentile rank of a value within a historical dataset.

        Uses the midpoint method: rank = (count_below + 0.5 * count_equal) / total.

        Args:
            history: List of past numeric observations.
            current_value: The value to rank against history.

        Returns:
            Percentile rank as a float between 0 and 100.
        """
        if not history: return 50.0
        count_smaller = sum(1 for x in history if x < current_value)
        count_equal = sum(1 for x in history if x == current_value)
        total_elements = len(history)
        return ((count_smaller + (0.5 * count_equal)) / total_elements) * 100
    
    def _fetch_and_cache_block(self, block_num, cache_dict):
        """Fetch a block with full transactions and receipts, then store processed data.

        This is the data collection layer: it retrieves on-chain data and
        pre-processes it into a normalized dictionary for downstream analysis.
        Revert details, per-transaction gas usage, and raw event logs are
        extracted here to avoid redundant RPC calls during alert evaluation.

        Args:
            block_num: The block number to fetch.
            cache_dict: Dictionary to store the processed block data, keyed by block number.
        """
        try:
            block = self.w3.eth.get_block(block_num, full_transactions=True)
            txs = block['transactions']
            count = len(txs)
            gas_used = block['gasUsed']
            
            revert_count = 0
            gas_price_sum = 0
            
            reverts_details = [] 
            tx_details = []

            if count > 0:
                for tx in txs:
                    gas_price_sum += tx['gasPrice']
                    status = 1
                    created_contract = None
                    gas_used_by_tx = 0
                    tx_logs = []

                    try:
                        receipt = self.w3.eth.get_transaction_receipt(tx['hash'])
                        status = receipt['status']
                        gas_used_by_tx = receipt['gasUsed']
                        
                        # A null 'to' field indicates contract creation
                        if tx['to'] is None:
                            created_contract = receipt.get('contractAddress')

                        if status == 0:
                            revert_count += 1
                            reverts_details.append({
                                'hash': tx['hash'].hex(),
                                'from': tx['from'],
                                'to': tx['to']
                            })
                        
                        # Collect raw event logs (address + topic signature)
                        # for downstream reentrancy detection in show_stats
                        if 'logs' in receipt:
                            for log in receipt['logs']:
                                if log['topics']:
                                    tx_logs.append({
                                        'address': log['address'],
                                        'topic0': log['topics'][0].hex()
                                    })

                    except Exception:
                        pass 
                    
                    tx_details.append({
                        'tx': tx,
                        'status': status,
                        'created_contract': created_contract,
                        'gas_used': gas_used_by_tx,
                        'logs': tx_logs
                    })
            
            cache_dict[block_num] = {
                'tx_count': count,
                'gas_used': gas_used,
                'avg_gas_per_tx': (gas_used / count) if count > 0 else 0,
                'avg_gas_price': (gas_price_sum / count) if count > 0 else 0,
                'revert_count': revert_count,
                'reverts_details': reverts_details,
                'tx_details': tx_details,
                'timestamp': block['timestamp']
            }
        except Exception as e:
            # Store empty fallback entry to prevent re-fetching on failure
            cache_dict[block_num] = {
                'tx_count': 0, 'gas_used': 0, 'avg_gas_per_tx': 0, 
                'avg_gas_price': 0, 'revert_count': 0,
                'reverts_details': [], 'tx_details': [], 'timestamp': 0
            }

    def _run_slither(self, file_path):
        """Run Slither static analysis on a local Solidity source file.

        Args:
            file_path: Path to the .sol file to analyze.
        """
        self.console.print(f"[bold blue]>> Running Slither on: {file_path}...[/bold blue]")
        
        try:
            command = ["slither", file_path]
            
            result = subprocess.run(
                command, 
                capture_output=True, 
                text=True, 
                check=False
            )
            
            # Slither may output findings to both stdout and stderr
            raw_output = result.stdout + "\n" + result.stderr
            output = raw_output.strip()

            if output:
                self.console.print(Panel(
                    output, 
                    title="[bold green]Slither Report (Details)[/bold green]", 
                    border_style="green",
                    expand=False
                ))
            else:
                self.console.print("[green]Slither found no issues.[/green]")

        except FileNotFoundError:
            self.console.print("[red]Command 'slither' not found. Is it installed?[/red]")
        except Exception as e:
            self.console.print(f"[red]Exception occurred:[/red] {e}")

    def _run_mythril(self, bytecode_hex, address="Unknown"):
        """Run Mythril symbolic execution analysis on raw EVM bytecode.

        Args:
            bytecode_hex: Hex-encoded bytecode string to analyze.
            address: Contract address for display purposes (default: "Unknown").
        """
        self.console.print(f"[bold yellow]>> Running Mythril (symbolic analysis) for {address}...[/bold yellow]")
        timeout_sec = 120
        
        self.console.print(f"[dim]Timeout: {timeout_sec}s. Analysis in progress...[/dim]")

        try:
            command = ["myth", "analyze", "-c", bytecode_hex, "-t", "1", "--execution-timeout", str(timeout_sec)]
            
            with self.console.status("[bold yellow]Mythril working...[/bold yellow]"):
                result = subprocess.run(
                    command, 
                    capture_output=True, 
                    text=True,
                    check=False
                )

            output_text = result.stdout.strip()

            if output_text:
                self.console.print(Panel(
                    output_text,
                    title=f"[bold yellow]Mythril Report ({address})[/bold yellow]",
                    border_style="yellow",
                    expand=False
                ))
            else:
                # Mythril sometimes writes errors only to stderr
                error_text = result.stderr.strip()
                if error_text:
                    self.console.print(f"[red]Mythril Error:[/red]\n{error_text}")
                else:
                    self.console.print("[dim]Mythril finished with no output (empty stdout/stderr).[/dim]")

        except FileNotFoundError:
            self.console.print("[red]Command 'myth' not found. Make sure you are in the correct venv.[/red]")
        except Exception as e:
            self.console.print(f"[red]Error running Mythril:[/red] {e}")

    def _get_verified_source(self, address):
        """Retrieve verified source code from Etherscan API v2 (Sepolia).

        Handles both flattened Solidity files and Standard JSON Input
        (multi-file) format returned by Etherscan.

        Args:
            address: The contract address to look up.

        Returns:
            Tuple of (is_verified: bool, source_code: str | None, filename: str | None).
        """
        url = "https://api.etherscan.io/v2/api"
        
        params = {
            "chainid": "11155111",  # Sepolia network ID
            "module": "contract",
            "action": "getsourcecode",
            "address": address,
            "apikey": ETHERSCAN_API_KEY
        }
        
        try:
            response = requests.get(url, params=params, timeout=10)
            
            if response.status_code != 200:
                self.console.print(f"[red]Etherscan API HTTP Error: {response.status_code}[/red]")
                return False, None, None

            data = response.json()
            
            if data['status'] == '1' and data['result']:
                result = data['result'][0]
                source_code = result['SourceCode']
                contract_name = result['ContractName'] or "Contract"
                
                # Empty SourceCode means the contract is not verified
                if not source_code:
                    return False, None, None
                
                # Handle Standard JSON Input format (multi-file, wrapped in double braces)
                if source_code.startswith('{{'):
                    return True, source_code[1:-1], f"{contract_name}.json"
                
                # Standard flattened Solidity source
                return True, source_code, f"{contract_name}.sol"
                
            return False, None, None
            
        except Exception as e:
            self.console.print(f"[red]Etherscan API v2 error: {e}[/red]")
            return False, None, None

    # ------------------------------------------------------------------
    # Option 1: Live Contract Detection
    # ------------------------------------------------------------------

    def detect_contracts(self):
        """Monitor new blocks in real-time and save bytecode of newly deployed contracts.

        Watches for transactions with a null 'to' field (contract creation),
        retrieves the deployed bytecode via eth_getCode, and persists it
        to disk under the Contracts/<address>/ directory.
        """
        if not self.connected:
            self.console.print("[red]No connection to node. Please connect first.[/red]")
            Prompt.ask("\nPress Enter to return")
            return

        main_save_dir = "Contracts"
        os.makedirs(main_save_dir, exist_ok=True)

        self.console.print(f"[bold blue]>> Starting live contract listener...[/bold blue]")
        self.console.print(f"[dim]Mode: Real-Time Raw Bytecode[/dim]")
        self.console.print(f"[dim]Output: ./{main_save_dir}/<ADDRESS>/bytecode.bin[/dim]")
        self.console.print("[dim]Press CTRL+C to stop scanning.[/dim]\n")

        try:
            current_block_num = self.w3.eth.block_number
            
            while True:
                try:
                    latest_node_block = self.w3.eth.block_number
                    
                    if current_block_num > latest_node_block:
                        # Wait for the next block to be mined
                        time.sleep(2)
                        continue

                    block = self.w3.eth.get_block(current_block_num, full_transactions=True)
                    tx_count = len(block.transactions)
                    
                    self.console.print(f"[cyan]Scanning block #{current_block_num} | TXs: {tx_count}[/cyan]", end="\r")

                    for tx in block.transactions:
                        # Null 'to' field indicates contract deployment
                        if tx['to'] is None:
                            self.console.print(f"\n[bold green]! NEW CONTRACT ![/bold green] (Block #{current_block_num})")
                            
                            try:
                                receipt = self.w3.eth.get_transaction_receipt(tx['hash'])
                                contract_address = receipt['contractAddress']
                                
                                if contract_address:
                                    bytecode = self.w3.eth.get_code(contract_address)
                                    
                                    if bytecode and len(bytecode) > 0:
                                        contract_dir = os.path.join(main_save_dir, contract_address)
                                        os.makedirs(contract_dir, exist_ok=True)
                                        
                                        file_path = os.path.join(contract_dir, "bytecode.bin")
                                        with open(file_path, "w") as f:
                                            f.write(self.w3.to_hex(bytecode))
                                        
                                        self.console.print(f"[dim]Saved bytecode: {file_path}[/dim]")
                                        
                                        info_panel = Panel(
                                            f"Address: [bold yellow]{contract_address}[/bold yellow]\n"
                                            f"Creator: {tx['from']}\n"
                                            f"Gas Used: {receipt['gasUsed']}\n"
                                            f"Size: {len(bytecode)} bytes",
                                            title="Deployment Details",
                                            border_style="green"
                                        )
                                        self.console.print(info_panel)
                                    else:
                                        self.console.print(f"[yellow]Address: {contract_address} (Empty bytecode / self-destructed)[/yellow]")
                            except Exception as e:
                                self.console.print(f"[red]Error fetching contract details: {e}[/red]")

                    current_block_num += 1

                except Exception as e:
                    self.console.print(f"\n[red]Scanning loop error: {e}[/red]")
                    time.sleep(2)

        except KeyboardInterrupt:
            self.console.print("\n[bold yellow]Scanning stopped.[/bold yellow]")
            Prompt.ask("\nPress Enter to return")

    # ------------------------------------------------------------------
    # Option 2: Block Statistics & Anomaly Detection
    # ------------------------------------------------------------------

    def show_stats(self):
        """Live block monitor with EWMA statistics and a multi-vector alert system.

        Continuously fetches new blocks, computes statistical metrics (EWMA,
        percentile ranks), and evaluates five alert categories:
            1. Failed Transactions (repeated reverts from a single sender)
            2. Front-Running (gas price anomaly vs. block/EWMA averages)
            3. High Frequency / Spam (address sends many txs in short window)
            4. Reentrancy (repeated event emissions in a single transaction)
            5. DoS (excessive gas limit reservation or computation)
        """
        if not self.connected:
            self.console.print("[red]No connection to node.[/red]")
            Prompt.ask("\nPress Enter to return")
            return

        BASE_URL = "https://sepolia.etherscan.io"
        
        # Sliding window buffer for per-address activity tracking (Alert 3)
        address_activity_window = deque() 

        block_cache = {}
        latest_network_block = self.w3.eth.block_number
        next_block_to_show = latest_network_block

        self.console.print(f"[bold yellow]>> Starting Monitor (Compact View). Start: {latest_network_block}[/bold yellow]")
        
        # Pre-fill historical block cache for initial EWMA calculations
        start_history_fill = max(0, next_block_to_show - ANALYSIS_WINDOW)
        with self.console.status("[bold cyan]Initializing...[/bold cyan]") as status:
            for b_idx in range(start_history_fill, next_block_to_show):
                status.update(f"Building history... {b_idx}")
                self._fetch_and_cache_block(b_idx, block_cache)

        try:
            while True:
                try:
                    latest_network_block = self.w3.eth.block_number

                    if next_block_to_show <= latest_network_block:
                        # Fetch and cache the block if not already present
                        if next_block_to_show not in block_cache:
                            with self.console.status(f"[cyan]Analyzing block {next_block_to_show}...[/cyan]"):
                                self._fetch_and_cache_block(next_block_to_show, block_cache)
                        
                        # Evict stale entries to bound memory usage
                        cleanup_thresh = next_block_to_show - ANALYSIS_WINDOW - 5
                        if cleanup_thresh in block_cache:
                            del block_cache[cleanup_thresh]

                        # Build the analysis window from cached blocks
                        history_window = []
                        for i in range(next_block_to_show - ANALYSIS_WINDOW, next_block_to_show + 1):
                            if i in block_cache: history_window.append(block_cache[i])
                        
                        if not history_window:
                            next_block_to_show += 1
                            continue

                        current = history_window[-1]
                        past = history_window[:-1]

                        # -- Compute EWMA and percentile metrics --
                        tx_counts = [d['tx_count'] for d in history_window]
                        gas_useds = [d['gas_used'] for d in history_window]
                        gas_prices = [d['avg_gas_price'] for d in history_window]
                        gas_per_txs = [d['avg_gas_per_tx'] for d in history_window]
                        revert_counts = [d['revert_count'] for d in history_window]

                        ewma_tx = self._calculate_ewma(tx_counts, ALPHA)
                        ewma_gas = self._calculate_ewma(gas_useds, ALPHA)
                        ewma_price = self._calculate_ewma(gas_prices, ALPHA)
                        ewma_gpt = self._calculate_ewma(gas_per_txs, ALPHA)
                        ewma_reverts = self._calculate_ewma(revert_counts, ALPHA)

                        if past:
                            p_tx = self._calculate_percentile_rank([d['tx_count'] for d in past], current['tx_count'])
                            p_gas = self._calculate_percentile_rank([d['gas_used'] for d in past], current['gas_used'])
                            p_price = self._calculate_percentile_rank([d['avg_gas_price'] for d in past], current['avg_gas_price'])
                            p_gpt = self._calculate_percentile_rank([d['avg_gas_per_tx'] for d in past], current['avg_gas_per_tx'])
                            p_reverts = self._calculate_percentile_rank([d['revert_count'] for d in past], current['revert_count'])
                        else:
                            p_tx = p_gas = p_price = p_gpt = p_reverts = 50.0

                        # -- Alert Evaluation --
                        # Collected as (Severity, Source, Context, Details) tuples
                        alert_rows = []

                        # Alert 1: Failed Transactions (multiple reverts from same sender)
                        revert_counts_by_addr = Counter()
                        for rev in current['reverts_details']:
                            revert_counts_by_addr[rev['from']] += 1
                        for addr, count in revert_counts_by_addr.items():
                            if count >= REVERT_NUMER:
                                sample = next((r for r in current['reverts_details'] if r['from'] == addr), None)

                                tx_link = f"{BASE_URL}/tx/0x{sample['hash']}"
                                alert_rows.append((
                                    "[red]Failed Transactions[/red]", 
                                    f"[link={tx_link}]{addr}↗[/link]",
                                    f"Target: {sample['to']}", 
                                    f"Count: {count}"
                                ))

                        # Alert 2: Gas Price Anomaly (potential front-running)
                        avg_block_price = current['avg_gas_price']
                        for item in current['tx_details']:
                            tx = item['tx']
                            if avg_block_price > 0 and tx['gasPrice'] > (avg_block_price * GAS_PRICE_BLOCK_MULT):
                                if ewma_price > 0 and tx['gasPrice'] > (ewma_price * GAS_PRICE_EWMA_MULT):
                                    price_gwei = self.w3.from_wei(tx['gasPrice'], 'gwei')
                                    
                                    # Determine transaction target for context
                                    if tx['to']:
                                        target_str = f"Target: {tx['to']}"
                                    elif item['created_contract']:
                                        target_str = f"Create: {item['created_contract']}"
                                    else:
                                        target_str = "Create (Address unknown)"

                                    tx_link = f"{BASE_URL}/tx/0x{tx['hash'].hex()}"
                                    alert_rows.append((
                                        "[yellow]Front-Running[/yellow]",
                                        f"[link={tx_link}]{tx['from']}↗[/link]",
                                        target_str,
                                        f"Price: {price_gwei:.2f} Gwei"
                                    ))

                        # Alert 5: DoS & Gas Anomalies (evaluated before Alert 3 for priority)
                        # Detects two attack vectors:
                        #   A. Block Stuffing: excessively high gas limit (space reservation)
                        #   B. Heavy Computation: excessively high gas usage (CPU load)
                        limit_threshold = max(ewma_gpt * DOS_LIMIT_MULTIPLIER, DOS_LIMIT_MIN)
                        usage_threshold = max(ewma_gpt * DOS_USAGE_MULTIPLIER, DOS_USAGE_MIN)

                        for item in current['tx_details']:
                            tx = item['tx']
                            used = item.get('gas_used', 0)
                            limit = tx['gas']

                            if limit > limit_threshold:
                                tx_link = f"{BASE_URL}/tx/0x{tx['hash'].hex()}"
                                alert_rows.append((
                                    "[bold red]DoS: Block Stuffing[/bold red]",
                                    f"[link={tx_link}]{tx['from']}↗[/link]",
                                    f"Target: {tx['to'] or 'Deploy'}",
                                    f"Limit: {limit:,} (High Reservation)"
                                ))
                            
                            elif used > usage_threshold:
                                ratio = used / ewma_gpt if ewma_gpt > 0 else 0
                                tx_link = f"{BASE_URL}/tx/0x{tx['hash'].hex()}"
                                alert_rows.append((
                                    "[bold red]DoS: Heavy Calc[/bold red]",
                                    f"[link={tx_link}]{tx['from']}↗[/link]",
                                    f"Target: {tx['to'] or 'Deploy'}",
                                    f"Used: {used:,} ({ratio:.1f}x avg)"
                                ))

                        # Alert 3: High Frequency / Spam
                        # Expire entries outside the sliding block window
                        while address_activity_window and address_activity_window[0][1] < (next_block_to_show - ACTIVITY_HISTORY_LEN):
                            address_activity_window.popleft()
                        current_block_activity = Counter([t['tx']['from'] for t in current['tx_details']])
                        for addr, count in current_block_activity.items():
                            address_activity_window.append((addr, next_block_to_show, count))
                        total_activity = Counter()
                        for addr, _, count in address_activity_window: total_activity[addr] += count
                        for addr, total_count in total_activity.items():
                            if total_count > HIGH_FREQ_TX_THRESHOLD:
                                tx_link = f"{BASE_URL}/address/{addr}"
                                alert_rows.append((
                                    "[dark_orange]High Freq/Spam[/dark_orange]",
                                    f"[link={tx_link}]{addr}↗[/link]",
                                    "-",
                                    f"{total_count} txs in last {ACTIVITY_HISTORY_LEN} blocks"
                                ))

                        # Alert 4: Reentrancy (repeated event emission pattern)
                        # Flags transactions where the same event fires repeatedly,
                        # which may indicate a reentrancy exploit loop
                        for item in current['tx_details']:
                            logs = item.get('logs', [])
                            if len(logs) < REENTRANCY_MIN_LOGS: continue

                            event_counter = Counter()
                            for log in logs:
                                key = (log['address'], log['topic0'])
                                event_counter[key] += 1
                            
                            for (victim_addr, topic), count in event_counter.items():
                                if count >= REENTRANCY_REPEAT_THRESHOLD:  
                                    tx = item['tx']
                                    
                                    # Determine if the victim was called directly or via proxy
                                    interacted_with = tx['to']
                                    context_str = ""
                                    
                                    if interacted_with and interacted_with.lower() != victim_addr.lower():
                                        context_str = f" via Proxy: {interacted_with}"
                                    else:
                                        context_str = " (Direct Call)"

                                    tx_link = f"{BASE_URL}/tx/0x{tx['hash'].hex()}"
                                    alert_rows.append((
                                        "[bold magenta]REENTRANCY (Loop)[/bold magenta]",
                                        f"[link={tx_link}]{tx['from']}↗[/link]",
                                        f"Victim: {victim_addr}{context_str}",
                                        f"Event: {topic[:10]}... (x{count})"
                                    ))
                                    break

                        # -- Presentation Layer --
                        self.print_header()
                        
                        # Statistics table
                        table = Table(title=f"Block Stats #{next_block_to_show}", box=box.SIMPLE_HEAD, expand=True)
                        table.add_column("Metric", style="cyan")
                        table.add_column("Current", justify="right", style="bold white")
                        table.add_column("EWMA", justify="right", style="dim")
                        table.add_column("Trend", justify="right")
                        table.add_column("Percentile", justify="right", style="bold")

                        def fmt_trend(curr, avg):
                            """Format the percentage deviation from the average as a colored arrow."""
                            if avg == 0: return "-"
                            diff = ((curr - avg) / avg) * 100
                            col = "yellow" if abs(diff) > 20 else "green"
                            icon = "↑" if diff > 0 else "↓"
                            return f"[{col}]{icon} {abs(diff):.1f}%[/{col}]"

                        def fmt_cent(p, reverse=False):
                            """Format a percentile value with color coding for extremes."""
                            is_high = p >= 90
                            col = "red" if (is_high and reverse) else ("green" if p <= 10 else "white")
                            if reverse and is_high: col = "bold red"
                            return f"[{col}]P{int(p)}[/{col}]"

                        table.add_row("Tx Count", str(current['tx_count']), f"{ewma_tx:.1f}", fmt_trend(current['tx_count'], ewma_tx), fmt_cent(p_tx))
                        
                        rev_pct = (current['revert_count'] / current['tx_count'] * 100) if current['tx_count'] > 0 else 0.0
                        table.add_row("Errors (Reverts)", f"{current['revert_count']} ({rev_pct:.1f}%)", f"{ewma_reverts:.1f}", fmt_trend(current['revert_count'], ewma_reverts), fmt_cent(p_reverts, reverse=True))
                        
                        table.add_row("Gas Used", f"{current['gas_used']:,}", f"{int(ewma_gas):,}", fmt_trend(current['gas_used'], ewma_gas), fmt_cent(p_gas))
                        table.add_row("Gas / Tx", f"{int(current['avg_gas_per_tx']):,}", f"{int(ewma_gpt):,}", fmt_trend(current['avg_gas_per_tx'], ewma_gpt), fmt_cent(p_gpt))
                        table.add_row("Gas Price", f"{self.w3.from_wei(current['avg_gas_price'], 'gwei'):.2f} Gwei", f"{self.w3.from_wei(ewma_price, 'gwei'):.2f}", fmt_trend(current['avg_gas_price'], ewma_price), fmt_cent(p_price, reverse=True))

                        self.console.print(table)

                        # Compact alerts table
                        if alert_rows:
                            alert_table = Table(title="[bold red]DETECTED THREATS[/bold red]", box=box.ROUNDED, expand=True, border_style="red")
                            alert_table.add_column("Type", style="bold")
                            alert_table.add_column("Source Address (Click for Etherscan)")
                            alert_table.add_column("Context")
                            alert_table.add_column("Details")

                            for row in alert_rows:
                                alert_table.add_row(*row)
                            
                            self.console.print(alert_table)
                        else:
                            self.console.print(Panel("[green]No anomalies detected in this block.[/green]", style="dim"))

                        next_block_to_show += 1
                        
                        # Reduce sleep when catching up to head of chain
                        lag = latest_network_block - next_block_to_show
                        time.sleep(0.5 if lag > 0 else 3.0)

                    else:
                        time.sleep(1)

                except Exception as e:
                    self.console.print(f"[red]Loop Error: {e}[/red]")
                    time.sleep(2)

        except KeyboardInterrupt:
            self.console.print("\n[yellow]Stopped.[/yellow]")
            Prompt.ask("\nPress Enter to return to menu")
            time.sleep(1)

    # ------------------------------------------------------------------
    # Option 3: Live Contract Scanning (Real-Time DAST)
    # ------------------------------------------------------------------

    def live_contract_scan(self):
        """Watch for newly deployed contracts and immediately analyze their bytecode with Mythril.

        Combines contract detection with on-the-fly dynamic analysis (DAST).
        Each new contract's bytecode is saved and passed to Mythril for
        symbolic execution to detect vulnerabilities in real time.
        """
        if not self.connected:
            self.console.print("[red]No connection to node.[/red]")
            Prompt.ask("\nPress Enter to return")
            return

        save_dir = "Contracts"
        os.makedirs(save_dir, exist_ok=True)

        self.console.print("[bold yellow]>> Starting live scanner (Mythril - DAST)...[/bold yellow]")
        self.console.print("[dim]Analyzing raw EVM bytecode in real time.[/dim]")
        
        try:
            latest_block = self.w3.eth.block_number
            self.console.print(f">> Waiting for new blocks from #{latest_block}...")
            
            while True:
                try:
                    current_block_num = self.w3.eth.block_number
                    
                    if current_block_num > latest_block:
                        block = self.w3.eth.get_block(current_block_num, full_transactions=True)
                        self.console.print(f"[cyan]Scanning block #{current_block_num} | TXs: {len(block.transactions)}[/cyan]", end="\r")
                        
                        for tx in block.transactions:
                            if tx['to'] is None: 
                                self.console.print(f"\n[bold green]! NEW CONTRACT ![/bold green] (Tx: {tx['hash'].hex()})")
                                
                                try:
                                    receipt = self.w3.eth.get_transaction_receipt(tx['hash'])
                                    contract_addr = receipt['contractAddress']
                                    
                                    if not contract_addr: continue

                                    contract_dir = os.path.join(save_dir, contract_addr)
                                    os.makedirs(contract_dir, exist_ok=True)

                                    self.console.print(f"Address: [yellow]{contract_addr}[/yellow]")

                                    bytecode = self.w3.eth.get_code(contract_addr).hex()
                                    
                                    if len(bytecode) > 10:
                                        bin_path = os.path.join(contract_dir, "bytecode.bin")
                                        with open(bin_path, "w") as f:
                                            f.write(bytecode)
                                        
                                        self._run_mythril(bytecode, contract_addr)
                                    else:
                                        self.console.print("[red]Empty bytecode (contract destroyed or error).[/red]")

                                except Exception as e:
                                    self.console.print(f"[red]Contract analysis error: {e}[/red]")

                        latest_block = current_block_num
                    
                    # Brief pause to avoid excessive CPU usage
                    time.sleep(1)

                except Exception as e:
                    self.console.print(f"[red]Main loop error: {e}[/red]")
                    time.sleep(5)

        except KeyboardInterrupt:
            self.console.print("\n[yellow]Scanning stopped.[/yellow]")
            Prompt.ask("\nPress Enter to return")

    # ------------------------------------------------------------------
    # Option 4: Targeted Contract Scan (by Address or Tx Hash)
    # ------------------------------------------------------------------

    def scan_contract_by_hash(self, target_input=None):
        """Perform hybrid SAST+DAST analysis on a specific contract.

        Resolves the target (transaction hash or contract address), retrieves
        bytecode for Mythril (DAST), and attempts to fetch verified source
        code from Etherscan for Slither (SAST).

        Args:
            target_input: Optional tx hash or contract address. If None,
                          the user is prompted interactively.
        """
        if not target_input:
            tx_hash = Prompt.ask("Enter transaction hash (tx hash) or contract address")
        else:
            tx_hash = target_input
            self.console.print(f"[bold blue]>> CLI Mode: Analyzing target: {tx_hash}[/bold blue]")
        
        address = None

        with self.console.status("Identifying target and fetching data..."):
            try:
                # Resolve input to a contract address
                if len(tx_hash) == 66:  # Transaction hash
                    tx = self.w3.eth.get_transaction(tx_hash)
                    if tx['to'] is None:  # Contract creation tx
                        receipt = self.w3.eth.get_transaction_receipt(tx_hash)
                        address = receipt['contractAddress']
                    else:  # Call to existing contract
                        address = tx['to']
                elif len(tx_hash) == 42:  # Direct address input
                    address = tx_hash
                
                if not address:
                    self.console.print("[red]Failed to resolve contract address.[/red]")
                    return

                self.console.print(f"[green]Target:[/green] {address}")
                
                save_dir = os.path.join("Contracts", address)
                os.makedirs(save_dir, exist_ok=True)

                # Step 1: Retrieve bytecode (always required for DAST)
                raw_code = self.w3.eth.get_code(address)
                bytecode = raw_code.hex()

                if len(bytecode) <= 10:
                    self.console.print("[red]Error: Empty bytecode (contract destroyed or EOA wallet).[/red]")
                    return

                bin_path = os.path.join(save_dir, "bytecode.bin")
                with open(bin_path, "w") as f:
                    f.write(bytecode)

                # Step 2: Static Analysis (SAST) via Slither if source is verified
                self.console.print("[dim]Checking source code verification (Etherscan)...[/dim]")
                is_verified, source_code, filename = self._get_verified_source(address)

                if is_verified:
                    self.console.print(f"[bold cyan]✓ Source code found ({filename}). Running SAST...[/bold cyan]")
                    
                    src_path = os.path.join(save_dir, filename)
                    with open(src_path, "w", encoding="utf-8") as f:
                        f.write(source_code)
                    
                    if filename.endswith(".sol"):
                        self._run_slither(src_path)
                    else:
                        self.console.print("[yellow]Skipped Slither: Multi-file JSON format (requires flattening).[/yellow]")
                else:
                    self.console.print("[dim]No source code available. Skipping static analysis (SAST).[/dim]")

                self.console.print(Rule(style="dim"))

                # Step 3: Dynamic Analysis (DAST) via Mythril (always run as complement)
                self.console.print(f"[bold yellow]→ Running DAST (Mythril) on bytecode...[/bold yellow]")
                self._run_mythril(bytecode, address)

            except Exception as e:
                self.console.print(f"[red]Operation error: {e}[/red]")
        
        # Only pause in interactive mode (no CLI argument provided)
        if not target_input:
            Prompt.ask("\nPress Enter to return")

    # ------------------------------------------------------------------
    # Option 5: Batch Scanning from Folder
    # ------------------------------------------------------------------

    def scan_contract_file(self):
        """Batch scan all .sol and .bin files in the Contracts directory.

        For .sol files: runs Slither (SAST).
        For .bin files: runs Mythril (DAST), then attempts to fetch and
        analyze verified source code from Etherscan if no .sol sibling exists.
        """
        base_dir = "Contracts"
        
        if not os.path.exists(base_dir):
            self.console.print(f"[red]Folder '{base_dir}' does not exist.[/red]")
            Prompt.ask("\nPress Enter to return")
            return

        self.console.print(f"[bold blue]>> Starting intelligent batch scan...[/bold blue]")
        
        found_files = []
        for root, dirs, files in os.walk(base_dir):
            for file in files:
                if file.endswith(".sol") or file.endswith(".bin"):
                    found_files.append(os.path.join(root, file))

        if not found_files:
            self.console.print("[yellow]No files to analyze.[/yellow]")
            return

        self.console.print(f"[green]Found {len(found_files)} files. Starting hybrid analysis...[/green]\n")

        for index, file_path in enumerate(found_files, 1):
            filename = os.path.basename(file_path)
            contract_address = os.path.basename(os.path.dirname(file_path))
            is_valid_address = len(contract_address) == 42 and contract_address.startswith("0x")

            self.console.print(Rule(f"[{index}/{len(found_files)}] {filename} ({contract_address})"))

            # Scenario A: .sol file found → run Static Analysis (SAST)
            if file_path.endswith(".sol"):
                self.console.print(f"[bold cyan]→ Static analysis (Slither)[/bold cyan]")
                self._run_slither(file_path)
            
            # Scenario B: .bin file found → run Dynamic Analysis (DAST) + attempt SAST
            elif file_path.endswith(".bin"):
                
                # Always run Mythril for bytecode files (core hybrid feature)
                self.console.print(f"[bold yellow]→ Symbolic analysis (Mythril)[/bold yellow]")
                try:
                    with open(file_path, 'r') as f:
                        bytecode = f.read().strip()
                    
                    if len(bytecode) > 10:
                        self._run_mythril(bytecode, contract_address)
                    else:
                        self.console.print("[red]Empty bytecode file.[/red]")
                except Exception as e:
                    self.console.print(f"[red]Error reading .bin file: {e}[/red]")

                # Check if source code is missing; attempt to fetch from Etherscan
                sibling_sol = False
                for f in os.listdir(os.path.dirname(file_path)):
                    if f.endswith(".sol"):
                        sibling_sol = True
                        break
                
                if not sibling_sol and is_valid_address:
                    self.console.print(f"[dim]No local .sol file. Attempting to fetch from Etherscan...[/dim]")
                    
                    is_verified, source_code, src_filename = self._get_verified_source(contract_address)
                    
                    if is_verified:
                        self.console.print(f"[bold green]✓ Source code retrieved! Running Slither (SAST supplement)...[/bold green]")
                        
                        new_source_path = os.path.join(os.path.dirname(file_path), src_filename)
                        with open(new_source_path, "w", encoding="utf-8") as f:
                            f.write(source_code)
                        
                        if src_filename.endswith(".sol"):
                            self._run_slither(new_source_path)
                        else:
                            self.console.print("[yellow]JSON format. Skipping Slither.[/yellow]")
                    else:
                        self.console.print("[dim]Not verified. Analysis limited to DAST (Mythril).[/dim]")

            time.sleep(1)

        self.console.print(Panel("[bold green]Batch scan complete![/bold green]", border_style="green"))
        
        # Only pause in interactive mode (no CLI arguments)
        if len(sys.argv) == 1:
            Prompt.ask("\nPress Enter to return")


    def run(self):
        """Application entry point: parse CLI arguments or launch the interactive menu.

        Supports three CLI flags for non-interactive use:
            -s / --scan <hash|address>  : Scan a specific target
            -f / --folder               : Batch scan the Contracts folder
            -m / --monitor              : Launch live block monitoring
        """
        parser = argparse.ArgumentParser(description="0xEtherSense - Smart Contract Security Analysis Tool")
        
        parser.add_argument("-s", "--scan", type=str, help="Scan a specific contract address or transaction hash")
        parser.add_argument("-f", "--folder", action="store_true", help="Batch scan all files in the 'Contracts' folder")
        parser.add_argument("-m", "--monitor", action="store_true", help="Start live block monitoring with anomaly detection")
        
        args = parser.parse_args()

        self.check_connection()
        self.print_header()

        # --- CLI Mode (non-interactive) ---
        if args.scan:
            self.scan_contract_by_hash(target_input=args.scan)
            sys.exit(0)
            
        elif args.folder:
            self.scan_contract_file()
            sys.exit(0)

        elif args.monitor:
            self.show_stats()
            sys.exit(0)

        # --- Interactive Mode (menu loop) ---
        while True:
            self.show_menu()
            choice = Prompt.ask("Select option", choices=["1", "2", "3", "4", "5", "6"], default="2")
            
            if choice == "1": self.detect_contracts()
            elif choice == "2": self.show_stats()
            elif choice == "3": self.live_contract_scan()
            elif choice == "4": self.scan_contract_by_hash()
            elif choice == "5": self.scan_contract_file()
            elif choice == "6": 
                self.console.print("[bold yellow]Goodbye![/bold yellow]")
                sys.exit()
            
            self.console.clear()
            self.print_header()

if __name__ == "__main__":
    try:
        app = BlockchainSecurityTool()
        app.run()
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(0)
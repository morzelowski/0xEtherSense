# 0xEtherSense - Smart Contract Security Analysis Tool

0xEtherSense is an advanced tool for real-time blockchain monitoring, anomaly detection, and hybrid (static and dynamic) security analysis of smart contracts on the Ethereum Sepolia testnet.

The tool combines block monitoring, detection of suspicious transaction patterns (e.g., front-running, re-entrancy attacks), and security scanning using recognized tools like `Slither` (SAST) and `Mythril` (DAST).

![0xEtherSense Screenshot](screenshot.png)

## Key Features

1.  **Live Detection**:
    - Monitors new blocks for contract creation transactions.
    - Automatically retrieves and saves the bytecode of newly deployed contracts.

2.  **Block Stats & Anomaly Detection**:
    - Calculates block statistics (gas usage, transaction count, errors) in real-time.
    - Detects potential threats using EWMA (Exponentially Weighted Moving Average) and percentile analysis:
        - **Failed Transactions**: Repeated errors (reverts) from a single sender.
        - **Front-Running**: Suspiciously high gas prices compared to the average.
        - **High Frequency / Spam**: Unusual activity from a single address in a short time window.
        - **Reentrancy**: Detection of event loops within a single transaction.
        - **DoS (Denial of Service)**: Detection of "block stuffing" (gas limit reservation) or excessive CPU usage (heavy calculation).

3.  **Live Contract Scan**:
    - Automatic dynamic analysis (DAST) of newly detected contracts using `Mythril`.

4.  **Targeted Contract Scan**:
    - Hybrid analysis of a specific contract (by address or transaction hash).
    - **SAST**: Retrieves verified source code from Etherscan and runs `Slither` (if available).
    - **DAST**: Retrieves bytecode from the node and runs `Mythril`.

5.  **Batch Scan**:
    - Analyzes all `.sol` (Slither) and `.bin` (Mythril) files in the local `Contracts/` directory.

## Requirements

*   **Python 3.8+**
*   **Ethereum Node**: Access to an RPC node (configured by default for Sepolia public node).
*   **Etherscan API Key**: For fetching verified source code (default key included in code, can be overridden in `config.json`).
*   **External Tools**:
    *   [Slither](https://github.com/crytic/slither): For Solidity static analysis.
    *   [Mythril](https://github.com/ConsenSys/mythril): For EVM bytecode symbolic analysis.

### Python Dependencies Installation

```bash
pip install -r requirements.txt
```

You will likely also need to install `slither-analyzer` and `mythril`.

```bash
pip install slither-analyzer mythril
```

## Configuration

Basic configuration is located in the `0xEtherSense.py` file. You can override specific parameters by creating a `config.json` file in the same directory.

Example `config.json`:

```json
{
    "NODE_URL": "https://your-own-rpc-node.example.com",
    "ETHERSCAN_API_KEY": "YOUR_API_KEY",
    "REVERT_NUMER": 5,
    "GAS_PRICE_BLOCK_MULT": 2.5
}
```

## Usage

Run the tool with:

```bash
python 0xEtherSense.py
```

### Interactive Mode (Menu)

When launched without arguments, you will see the main menu:

1.  **Detect live contracts**: Listen for new contracts and save their bytecode.
2.  **Block & transaction analysis**: Monitor statistics and detect anomalies.
3.  **Scan contracts live**: Listen and immediately scan (Mythril).
4.  **Scan contract (address)**: Enter address/hash to scan a specific target.
5.  **Scan contracts from folder**: Scan everything in the `Contracts` folder.
6.  **Exit**: Quit.

### Command Line Interface (CLI) Mode

You can also use flags to automate tasks:

-   Monitoring (stats and anomalies):
    ```bash
    python 0xEtherSense.py --monitor
    ```

-   Scan a specific contract:
    ```bash
    python 0xEtherSense.py --scan 0x1234...address...
    ```
    or by creation transaction hash:
    ```bash
    python 0xEtherSense.py --scan 0xabcd...hash...
    ```

-   Scan `Contracts` folder:
    ```bash
    python 0xEtherSense.py --folder
    ```

## Directory Structure

The tool creates a `Contracts/` directory to store data:
-   `Contracts/<Contract_Address>/bytecode.bin`: Raw bytecode.
-   `Contracts/<Contract_Address>/<Name>.sol`: Source code (if fetched from Etherscan).

## License

This project is licensed under the **PolyForm Noncommercial License 1.0.0**. See the `LICENSE.md` file for more details.

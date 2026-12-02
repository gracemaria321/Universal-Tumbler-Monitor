import asyncio
import json
import os
import time
from collections import OrderedDict
from typing import Optional
from colorama import Fore, Style, init
from dotenv import load_dotenv
from web3 import AsyncWeb3, Web3
from web3.middleware import ExtraDataToPOAMiddleware
from web3.providers import AsyncHTTPProvider

init(autoreset=True)
load_dotenv()

CHAIN_CONFIGS = [
    {"name": "Ethereum", "chain_id": 1,     "env_var": "ETH_RPC_URL",  "poll_interval": 4.0, "is_poa": False},
    {"name": "Arbitrum", "chain_id": 42161, "env_var": "ARB_RPC_URL",  "poll_interval": 1.5, "is_poa": False},
    {"name": "Base",     "chain_id": 8453,  "env_var": "BASE_RPC_URL", "poll_interval": 1.5, "is_poa": False},
    {"name": "BSC",      "chain_id": 56,    "env_var": "BSC_RPC_URL",  "poll_interval": 2.0, "is_poa": True},
]


class UniversalMixerRegistry:
    def __init__(self, config_path: str = "mixers.json"):
        self.config_path = config_path
        self.registry: dict[int, dict[str, dict]] = {}
        self.reload()

    def reload(self) -> None:
        with open(self.config_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)

        self.registry.clear()
        for chain_id_str, contracts in raw_data.items():
            self.registry[int(chain_id_str)] = {
                addr.lower(): meta for addr, meta in contracts.items()
            }

    def get_mixer_addresses(self, chain_id: int) -> set[str]:
        return set(self.registry.get(chain_id, {}).keys())

    def lookup(self, chain_id: int, address: Optional[str]) -> Optional[dict]:
        if not address:
            return None
        return self.registry.get(chain_id, {}).get(address.lower())


class TaintTracker:
    def __init__(self, max_size: int = 50_000, ttl_seconds: int = 7 * 86400, max_hops: int = 2):
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self.max_hops = max_hops
        self._wallets: OrderedDict[str, dict] = OrderedDict()

    def flag_wallet(self, address: str, protocol: str, asset: str, hop: int, tx_hash: str) -> bool:
        addr = address.lower()
        if hop > self.max_hops:
            return False

        if addr in self._wallets and self._wallets[addr]["hop"] <= hop:
            return False

        self._wallets[addr] = {
            "protocol": protocol,
            "asset": asset,
            "hop": hop,
            "source_tx": tx_hash,
            "timestamp": time.time(),
        }
        self._wallets.move_to_end(addr)

        if len(self._wallets) > self.max_size:
            self._wallets.popitem(last=False)
        return True

    def get_taint(self, address: Optional[str]) -> Optional[dict]:
        if not address:
            return None
        addr = address.lower()
        record = self._wallets.get(addr)
        if not record:
            return None

        if time.time() - record["timestamp"] > self.ttl_seconds:
            del self._wallets[addr]
            return None
        return record


class AsyncChainMixerMonitor:
    TORNADO_WITHDRAW_TOPIC = Web3.keccak(text="Withdrawal(address,bytes32,address,uint256)").hex()
    # Ensure 0x prefix consistency across web3 v6/v7
    if not TORNADO_WITHDRAW_TOPIC.startswith("0x"):
        TORNADO_WITHDRAW_TOPIC = "0x" + TORNADO_WITHDRAW_TOPIC

    def __init__(
        self,
        chain_name: str,
        expected_chain_id: int,
        rpc_url: str,
        registry: UniversalMixerRegistry,
        tracker: TaintTracker,
        poll_interval: float = 2.0,
        is_poa: bool = False,
    ):
        self.chain_name = chain_name
        self.expected_chain_id = expected_chain_id
        self.w3 = AsyncWeb3(AsyncHTTPProvider(rpc_url, request_kwargs={"timeout": 20}))

        # FIX 1: Inject POA middleware for BSC / Polygon / Gnosis chains
        if is_poa:
            self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)

        self.registry = registry
        self.tracker = tracker
        self.poll_interval = poll_interval
        self.chain_id: int = expected_chain_id
        self.trace_supported: Optional[bool] = None

    async def _extract_internal_withdrawals(self, block_number: int) -> list[dict]:
        withdrawals = []
        mixer_set = self.registry.get_mixer_addresses(self.chain_id)
        if not mixer_set:
            return withdrawals

        # Method A: Async Call Tracer
        if self.trace_supported is not False:
            try:
                traces = await self.w3.provider.make_request(
                    "debug_traceBlockByNumber",
                    [hex(block_number), {"tracer": "callTracer"}],
                )
                if "result" in traces and traces["result"] is not None:
                    self.trace_supported = True
                    for tx_trace in traces["result"]:
                        tx_hash = tx_trace.get("txHash", "unknown")
                        self._walk_call_tree(tx_trace.get("result", {}), tx_hash, withdrawals)
                    return withdrawals
                else:
                    self.trace_supported = False
            except Exception:
                self.trace_supported = False

        # Method B: Async Event Log Fallback
        # FIX 2: Filter by topic0 instead of multi-address array so public BSC RPCs don't throw -32005
        try:
            logs = await self.w3.eth.get_logs({
                "fromBlock": block_number,
                "toBlock": block_number,
                "topics": [self.TORNADO_WITHDRAW_TOPIC],
            })
            for log in logs:
                mixer_addr = log["address"].lower()
                meta = self.registry.lookup(self.chain_id, mixer_addr)
                if not meta:
                    continue

                raw_data = bytes(log["data"])
                if len(raw_data) >= 32:
                    recipient = "0x" + raw_data[12:32].hex()
                    tx_hash = log["transactionHash"].hex()
                    if not tx_hash.startswith("0x"):
                        tx_hash = "0x" + tx_hash
                    withdrawals.append({
                        "mixer": mixer_addr,
                        "recipient": recipient.lower(),
                        "protocol": meta["protocol"],
                        "asset": meta["asset"],
                        "tx_hash": tx_hash,
                    })
        except Exception as e:
            print(f"{Fore.YELLOW}[{self.chain_name}] Log scan warning on block {block_number}: {e}")

        return withdrawals

    def _walk_call_tree(self, call_node: dict, tx_hash: str, results: list[dict]) -> None:
        if not call_node:
            return

        caller = call_node.get("from", "").lower()
        callee = call_node.get("to", "").lower()
        value_hex = call_node.get("value", "0x0")
        value_wei = int(value_hex, 16) if value_hex else 0

        meta = self.registry.lookup(self.chain_id, caller)
        if meta and callee and value_wei > 0 and not self.registry.lookup(self.chain_id, callee):
            results.append({
                "mixer": caller,
                "recipient": callee,
                "protocol": meta["protocol"],
                "asset": meta["asset"],
                "tx_hash": tx_hash,
            })

        for subcall in call_node.get("calls", []):
            self._walk_call_tree(subcall, tx_hash, results)

    async def process_block(self, block_number: int) -> None:
        for w in await self._extract_internal_withdrawals(block_number):
            is_new = self.tracker.flag_wallet(
                address=w["recipient"],
                protocol=w["protocol"],
                asset=w["asset"],
                hop=1,
                tx_hash=w["tx_hash"],
            )
            if is_new:
                print(
                    f"{Fore.CYAN}[{self.chain_name} | WITHDRAWAL] Block {block_number} | "
                    f"{w['protocol']} ({w['asset']}) -> {w['recipient']} | Tx: {w['tx_hash']}"
                )

        block = await self.w3.eth.get_block(block_number, full_transactions=True)
        for tx in block.transactions:
            sender = tx["from"].lower()
            recipient = tx["to"].lower() if tx.get("to") else None
            tx_hash = tx["hash"].hex()
            if not tx_hash.startswith("0x"):
                tx_hash = "0x" + tx_hash

            direct_mixer = self.registry.lookup(self.chain_id, sender)
            if direct_mixer and recipient:
                self.tracker.flag_wallet(recipient, direct_mixer["protocol"], direct_mixer["asset"], 1, tx_hash)

            taint = self.tracker.get_taint(sender)
            if not taint:
                continue

            if recipient is None:
                receipt = await self.w3.eth.get_transaction_receipt(tx_hash)
                contract_addr = receipt.get("contractAddress")
                print(f"{Fore.RED}{Style.BRIGHT}" + "=" * 76)
                print(f"{Fore.RED}{Style.BRIGHT}[ALERT | {self.chain_name.upper()}] CONTRACT CREATED BY MIXER-FUNDED WALLET!")
                print(f"{Fore.RED}  Chain:           {self.chain_name} (ID: {self.chain_id})")
                print(f"{Fore.RED}  Block:           {block_number}")
                print(f"{Fore.RED}  Deployer:        {sender} (Hop #{taint['hop']})")
                print(f"{Fore.RED}  New Contract:    {contract_addr}")
                print(f"{Fore.RED}  Funding Source:  {taint['protocol']} ({taint['asset']})")
                print(f"{Fore.RED}  Funding Tx:      {taint['source_tx']}")
                print(f"{Fore.RED}  Deployment Tx:   {tx_hash}")
                print(f"{Fore.RED}{Style.BRIGHT}" + "=" * 76)

            elif int(tx.get("value", 0)) > 0 and not self.registry.lookup(self.chain_id, recipient):
                propagated = self.tracker.flag_wallet(
                    address=recipient,
                    protocol=taint["protocol"],
                    asset=taint["asset"],
                    hop=taint["hop"] + 1,
                    tx_hash=taint["source_tx"],
                )
                if propagated:
                    print(
                        f"{Fore.YELLOW}[{self.chain_name} | HOP #{taint['hop'] + 1}] "
                        f"{sender} -> {recipient} (Origin: {taint['protocol']})"
                    )

    async def start(self) -> None:
        try:
            if not await self.w3.is_connected():
                print(f"{Fore.RED}[{self.chain_name}] Failed to connect to RPC endpoint.")
                return

            self.chain_id = await self.w3.eth.chain_id
            if self.chain_id != self.expected_chain_id:
                print(
                    f"{Fore.RED}[{self.chain_name}] Chain ID mismatch: "
                    f"expected {self.expected_chain_id}, got {self.chain_id}"
                )
                return

            # Start 1 block behind tip so logs & receipts are guaranteed indexed
            last_block = (await self.w3.eth.block_number) - 1
            mixer_count = len(self.registry.get_mixer_addresses(self.chain_id))
            print(
                f"{Fore.GREEN}[{self.chain_name}] Online (Chain ID {self.chain_id}) | "
                f"Watching {mixer_count} mixer contracts from block {last_block}"
            )

            while True:
                try:
                    safe_tip = (await self.w3.eth.block_number) - 1
                    if safe_tip - last_block > 50:
                        print(f"{Fore.YELLOW}[{self.chain_name}] Skipping {safe_tip - last_block - 50} stale blocks...")
                        last_block = safe_tip - 50

                    while last_block < safe_tip:
                        last_block += 1
                        await self.process_block(last_block)

                    await asyncio.sleep(self.poll_interval)
                except asyncio.CancelledError:
                    print(f"{Fore.YELLOW}[{self.chain_name}] Shutting down...")
                    break
                except Exception as e:
                    print(f"{Fore.RED}[{self.chain_name} | ERROR] {e}")
                    await asyncio.sleep(5)
        finally:
            # FIX 4: Cleanly close aiohttp session on shutdown
            await self.w3.provider.disconnect()


async def run_all_chains() -> None:
    registry = UniversalMixerRegistry("mixers.json")
    monitors = []

    for cfg in CHAIN_CONFIGS:
        rpc_url = os.getenv(cfg["env_var"])
        if not rpc_url:
            print(f"{Fore.YELLOW}[SKIP] {cfg['name']}: {cfg['env_var']} not set in .env")
            continue

        tracker = TaintTracker(max_size=50_000, ttl_seconds=7 * 86400, max_hops=2)
        monitors.append(
            AsyncChainMixerMonitor(
                chain_name=cfg["name"],
                expected_chain_id=cfg["chain_id"],
                rpc_url=rpc_url,
                registry=registry,
                tracker=tracker,
                poll_interval=cfg["poll_interval"],
                is_poa=cfg["is_poa"],
            )
        )

    if not monitors:
        raise RuntimeError("No valid RPC URLs configured. Check your .env file.")

    # FIX 3: Surface any task-level exceptions explicitly
    results = await asyncio.gather(*(m.start() for m in monitors), return_exceptions=True)
    for cfg, res in zip(CHAIN_CONFIGS, results):
        if isinstance(res, Exception):
            print(f"{Fore.RED}[{cfg['name']} | CRASH] {res}")


if __name__ == "__main__":
    try:
        asyncio.run(run_all_chains())
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}All chain monitors stopped.")
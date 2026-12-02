import asyncio
import os
from dotenv import load_dotenv
from multi_chain_monitor import (
    AsyncChainMixerMonitor,
    TaintTracker,
    UniversalMixerRegistry,
)

load_dotenv()

async def test_historical_blocks():
    rpc_url = os.getenv("ETH_RPC_URL")
    registry = UniversalMixerRegistry("mixers.json")
    tracker = TaintTracker(max_size=10_000, ttl_seconds=86400, max_hops=2)

    monitor = AsyncChainMixerMonitor(
        chain_name="Ethereum-Test",
        expected_chain_id=1,
        rpc_url=rpc_url,
        registry=registry,
        tracker=tracker,
    )

    # Example: Replay a range of Ethereum blocks to verify Withdrawal log parsing
    # Block 18771850–18771860 (around the OKX DEX exploit timeframe)
    start_block = 18771850
    end_block = 18771855

    print(f"Replaying blocks {start_block} to {end_block}...")
    for block_num in range(start_block, end_block + 1):
        await monitor.process_block(block_num)
        print(f"Processed block {block_num} | Tracked tainted wallets: {len(tracker._wallets)}")

if __name__ == "__main__":
    asyncio.run(test_historical_blocks())
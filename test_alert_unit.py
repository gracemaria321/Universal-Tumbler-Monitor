import asyncio
from unittest.mock import AsyncMock, MagicMock
from hexbytes import HexBytes
from multi_chain_monitor import (
    AsyncChainMixerMonitor,
    TaintTracker,
    UniversalMixerRegistry,
)

async def run_unit_test():
    registry = UniversalMixerRegistry("mixers.json")
    tracker = TaintTracker(max_hops=2)

    # Bypass real network connection for unit testing
    monitor = AsyncChainMixerMonitor(
        chain_name="Ethereum-Mock",
        expected_chain_id=1,
        rpc_url="http://localhost:8545",
        registry=registry,
        tracker=tracker,
    )

    # 1. Simulate a Tornado Cash withdrawal to Burner Wallet A
    burner_a = "0x1111111111111111111111111111111111111111"
    burner_b = "0x2222222222222222222222222222222222222222"
    fake_contract = "0x9999999999999999999999999999999999999999"

    tracker.flag_wallet(
        address=burner_a,
        protocol="Tornado Cash",
        asset="10 ETH",
        hop=1,
        tx_hash="0xaaa111",
    )

    # 2. Mock block with two txs:
    #    Tx 1: Burner A sends 1 ETH to Burner B (Hop #2)
    #    Tx 2: Burner B deploys a smart contract (to: None)
    mock_block = MagicMock()
    mock_block.transactions = [
        {
            "from": burner_a,
            "to": burner_b,
            "value": 10**18,
            "hash": HexBytes("0xbbb222"),
        },
        {
            "from": burner_b,
            "to": None,  # Contract creation!
            "value": 0,
            "hash": HexBytes("0xccc333"),
        },
    ]

    monitor._extract_internal_withdrawals = AsyncMock(return_value=[])
    monitor.w3.eth.get_block = AsyncMock(return_value=mock_block)
    monitor.w3.eth.get_transaction_receipt = AsyncMock(
        return_value={"contractAddress": fake_contract}
    )

    await monitor.process_block(20_000_000)

if __name__ == "__main__":
    asyncio.run(run_unit_test())
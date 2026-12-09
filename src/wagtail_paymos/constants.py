"""Canonical Paymos Merchant API constants for wagtail-paymos.

Paymos is a custodial crypto payment processor supporting 4 stablecoins
(USDT, USDC, USD1, DAI) and 1 gold-backed asset (XAUT) across 13 mainnet
deposit networks and 11 withdrawal networks (NEAR and SUI are deposit-only),
plus 45 fiat invoicing currencies.
"""

from __future__ import annotations

from ._version import __version__

# Single canonical API base URL shared by Sandbox (pk_test_*/rk_test_*)
# and Production (pk_live_*/rk_live_*).
PAYMOS_BASE_URL = "https://api.paymos.io"

USER_AGENT = f"paymos-wagtail/{__version__}"

DEFAULT_TIMEOUT_SECONDS = 15
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 120

DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400

DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

# 4 supported stablecoins.
PAYMOS_STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (never classified as a stablecoin).
PAYMOS_GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto currencies (4 stablecoins + 1 gold-backed asset).
CRYPTO_CURRENCIES: tuple[str, ...] = PAYMOS_STABLECOINS + PAYMOS_GOLD_BACKED_ASSETS

# All 13 mainnet deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
    "SUI",
)

# All 11 mainnet withdrawal networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

# Deposit-only networks that cannot be used as withdrawal destinations.
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact 45 Paymos fiat invoicing currencies (ISO-4217).
FIAT_CURRENCIES: tuple[str, ...] = (
    "USD",
    "EUR",
    "GBP",
    "CHF",
    "CAD",
    "AUD",
    "NZD",
    "JPY",
    "PLN",
    "CZK",
    "DKK",
    "SEK",
    "NOK",
    "HUF",
    "RUB",
    "UAH",
    "GEL",
    "CNY",
    "HKD",
    "KRW",
    "INR",
    "IDR",
    "MYR",
    "PHP",
    "THB",
    "VND",
    "PKR",
    "SGD",
    "BRL",
    "MXN",
    "ARS",
    "CLP",
    "TRY",
    "AED",
    "ILS",
    "NGN",
    "ZAR",
    "BDT",
    "BHD",
    "BMD",
    "KWD",
    "LKR",
    "MMK",
    "SAR",
    "TWD",
)

# All 50 supported invoice currencies (5 crypto + 45 fiat).
SUPPORTED_CURRENCIES: tuple[str, ...] = CRYPTO_CURRENCIES + FIAT_CURRENCIES

INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

_CRYPTO_CURRENCY_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_CURRENCY_SET = frozenset(FIAT_CURRENCIES)
_SUPPORTED_CURRENCY_SET = frozenset(SUPPORTED_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)

_NETWORK_LABELS: dict[str, str] = {
    "TRC20": "TRON (TRC20)",
    "ERC20": "Ethereum (ERC20)",
    "BEP20": "BNB Smart Chain (BEP20)",
    "POLYGON": "Polygon (POLYGON)",
    "ARBITRUM": "Arbitrum One (ARBITRUM)",
    "OPTIMISM": "Optimism (OPTIMISM)",
    "BASE": "Base (BASE)",
    "TON": "TON (TON)",
    "AVAX": "Avalanche C-Chain (AVAX)",
    "SOL": "Solana (SOL)",
    "NEAR": "NEAR Protocol (NEAR — deposit only)",
    "PLASMA": "Plasma (PLASMA)",
    "SUI": "Sui (SUI — deposit only)",
}

CURRENCY_CHOICES: tuple[tuple[str, str], ...] = tuple(
    (code, f"{code} (Gold-backed)" if code == "XAUT" else code)
    for code in FIAT_CURRENCIES + CRYPTO_CURRENCIES
)

DEPOSIT_NETWORK_CHOICES: tuple[tuple[str, str], ...] = tuple(
    (code, _NETWORK_LABELS[code]) for code in DEPOSIT_NETWORKS
)


def is_crypto_currency(currency: str) -> bool:
    """Return ``True`` if ``currency`` is one of the 5 Paymos crypto currencies."""
    if not isinstance(currency, str):
        return False
    return currency.strip().upper() in _CRYPTO_CURRENCY_SET


def is_fiat_currency(currency: str) -> bool:
    """Return ``True`` if ``currency`` is one of the 45 Paymos fiat currencies."""
    if not isinstance(currency, str):
        return False
    return currency.strip().upper() in _FIAT_CURRENCY_SET


def is_supported_currency(currency: str) -> bool:
    """Return ``True`` if ``currency`` is in the Paymos invoice currency allowlist."""
    if not isinstance(currency, str):
        return False
    return currency.strip().upper() in _SUPPORTED_CURRENCY_SET


def is_deposit_network(network: str) -> bool:
    """Return ``True`` if ``network`` is one of the 13 Paymos deposit networks."""
    if not isinstance(network, str):
        return False
    return network.strip().upper() in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: str) -> bool:
    """Return ``True`` if ``network`` is one of the 11 Paymos withdrawal networks."""
    if not isinstance(network, str):
        return False
    return network.strip().upper() in _WITHDRAWAL_NETWORK_SET

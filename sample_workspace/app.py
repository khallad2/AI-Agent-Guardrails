"""Tiny sample module with an intentional bug for the Coding Agent demo."""


def calculate_discount(price_cents: int, discount_percent: int) -> int:
    # Intentional bug: adds instead of subtracting so tests fail in the Doom-Loop demo
    return price_cents + (price_cents * discount_percent) // 100

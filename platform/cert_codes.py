"""
Self-contained ISO/IEC 18004 QR Code (Versions 1-6, Byte mode, ECC-L)
and ISO/IEC 15417 Code-128B optical barcode encoders for ROCK BANK LAB credentials.
Zero external dependencies and 100% CSP/offline safe.
"""

# Code-128B exact bar/space patterns (indices 0..106)
_C128_PATTERNS = [
    "11011001100", "11001101100", "11001100110", "10010011000", "10010001100",
    "10001001100", "10011001000", "10011000100", "10001100100", "11001001000",
    "11001000100", "11000100100", "10110011100", "10011011100", "10011001110",
    "10111001100", "10011101100", "10011100110", "11001110010", "11001011100",
    "11001001110", "11011100100", "11001110100", "11101101110", "11101001100",
    "11100101100", "11100100110", "11101100100", "11100110100", "11100110010",
    "11011011000", "11011000110", "11000110110", "10100011000", "10001011000",
    "10001000110", "10110001000", "10001101000", "10001100010", "11010001000",
    "11000101000", "11000100010", "10110111000", "10110001110", "10001101110",
    "10111011000", "10111000110", "10001110110", "11101110110", "11010001110",
    "11000101110", "11011101000", "11011100010", "11011101110", "11101011000",
    "11101000110", "11100010110", "11101101000", "11101100010", "11100011010",
    "11101111010", "11001000010", "11110001010", "10100110000", "10100001100",
    "10010110000", "10010000110", "10000101100", "10000100110", "10110010000",
    "10110000100", "10011010000", "10011000010", "10000110100", "10000110010",
    "11000010010", "11001010000", "11110111010", "11000010100", "10001111010",
    "10100111100", "10010111100", "10010011110", "10111100100", "10011110100",
    "10011110010", "11110100100", "11110010100", "11110010010", "11011011110",
    "11011110110", "11110110110", "10101111000", "10100011110", "10001011110",
    "10111101000", "10111100010", "11110101000", "11110100010", "10111011110",
    "10111101110", "11101011110", "11110101110", "11010000100", "11010010000",
    "11010011100", "1100011101011",
]


def encode_code128b(text: str) -> str:
    """Return bit-string ('1'=bar, '0'=space) per Code-128B with check digit."""
    clean = "".join(ch if 32 <= ord(ch) <= 126 else "-" for ch in (text or "BAM-VAPT"))
    start_b = 104
    checksum = start_b
    bits = [_C128_PATTERNS[start_b]]
    for idx, ch in enumerate(clean, start=1):
        val = ord(ch) - 32
        checksum += idx * val
        bits.append(_C128_PATTERNS[val])
    bits.append(_C128_PATTERNS[checksum % 103])
    bits.append(_C128_PATTERNS[106])  # Stop
    return "".join(bits)


# GF(256) with primitive polynomial 0x11D for QR Reed-Solomon ECC
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_gen_poly(degree: int) -> list:
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coeff in enumerate(poly):
            nxt[j] ^= coeff
            nxt[j + 1] ^= _gf_mul(coeff, root)
        poly = nxt
    return poly


def _rs_remainder(data: list, ec_len: int) -> list:
    gen = _rs_gen_poly(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data):]


# QR Versions 1..6 (ECC-L): (version, size, total_data_bytes, ec_per_block, blocks, align_coords)
_QR_SPECS = [
    (1, 21, 19, 7, 1, []),
    (2, 25, 34, 10, 1, [6, 18]),
    (3, 29, 55, 15, 1, [6, 22]),
    (4, 33, 80, 20, 1, [6, 26]),
    (5, 37, 108, 26, 1, [6, 30]),
    (6, 41, 136, 18, 2, [6, 34]),
]

# Precomputed 15-bit BCH format info strings for ECC-L (01) and masks 0..7
_FORMAT_L = [
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
]


def _draw_finder(grid, reserved, r0: int, c0: int):
    size = len(grid)
    for dr in range(-1, 8):
        for dc in range(-1, 8):
            r, c = r0 + dr, c0 + dc
            if not (0 <= r < size and 0 <= c < size):
                continue
            reserved[r][c] = True
            if dr in (-1, 7) or dc in (-1, 7):
                grid[r][c] = 0
            elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                grid[r][c] = 1
            else:
                grid[r][c] = 0


def _draw_align(grid, reserved, cr: int, cc: int):
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            r, c = cr + dr, cc + dc
            reserved[r][c] = True
            grid[r][c] = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0


def encode_qr_matrix(text: str) -> list:
    """Encode UTF-8 string into an ISO/IEC 18004 QR boolean matrix (ECC-L)."""
    raw = (text or "https://rockbank-academy.onrender.com/verify").encode("utf-8")
    spec = next((s for s in _QR_SPECS if len(raw) + 2 <= s[2]), None)
    if spec is None:
        raw = raw[:132]
        spec = _QR_SPECS[-1]

    ver, size, data_cap, ec_len, num_blocks, align_coords = spec

    # Bit stream: mode 0100 (Byte) + 8-bit char count + payload + terminator + padding
    bits = [0, 1, 0, 0]
    for b in range(7, -1, -1):
        bits.append((len(raw) >> b) & 1)
    for byte in raw:
        for b in range(7, -1, -1):
            bits.append((byte >> b) & 1)
    total_bits = data_cap * 8
    term = min(4, total_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)
    data_bytes = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        data_bytes.append(val)
    pad_cycle = (0xEC, 0x11)
    p_idx = 0
    while len(data_bytes) < data_cap:
        data_bytes.append(pad_cycle[p_idx % 2])
        p_idx += 1

    # Split into equal blocks for V1-V6 ECC-L and append RS parity bytes
    blk_sz = data_cap // num_blocks
    data_blocks = [data_bytes[i * blk_sz:(i + 1) * blk_sz] for i in range(num_blocks)]
    ec_blocks = [_rs_remainder(blk, ec_len) for blk in data_blocks]

    codewords = []
    for i in range(blk_sz):
        for blk in data_blocks:
            codewords.append(blk[i])
    for i in range(ec_len):
        for ec in ec_blocks:
            codewords.append(ec[i])

    stream = []
    for cw in codewords:
        for b in range(7, -1, -1):
            stream.append((cw >> b) & 1)

    grid = [[0] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    _draw_finder(grid, reserved, 0, 0)
    _draw_finder(grid, reserved, 0, size - 7)
    _draw_finder(grid, reserved, size - 7, 0)

    if len(align_coords) >= 2:
        for r in align_coords:
            for c in align_coords:
                if not reserved[r][c]:
                    _draw_align(grid, reserved, r, c)

    for i in range(8, size - 8):
        if not reserved[6][i]:
            reserved[6][i] = True
            grid[6][i] = 1 if i % 2 == 0 else 0
        if not reserved[i][6]:
            reserved[i][6] = True
            grid[i][6] = 1 if i % 2 == 0 else 0

    reserved[size - 8][8] = True
    grid[size - 8][8] = 1

    # Reserve format info areas
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
    for i in range(7):
        reserved[size - 1 - i][8] = True

    # Place data bits in upward/downward zigzag
    bit_idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    grid[r][c] = stream[bit_idx] if bit_idx < len(stream) else 0
                    bit_idx += 1
        up = not up
        col -= 2

    # Choose optimal mask (0..7)
    best_mask = 0
    best_grid = None
    best_pen = 10**9
    for mask in range(8):
        cand = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if reserved[r][c]:
                    continue
                invert = (
                    (mask == 0 and (r + c) % 2 == 0)
                    or (mask == 1 and r % 2 == 0)
                    or (mask == 2 and c % 3 == 0)
                    or (mask == 3 and (r + c) % 3 == 0)
                    or (mask == 4 and (r // 2 + c // 3) % 2 == 0)
                    or (mask == 5 and (r * c) % 2 + (r * c) % 3 == 0)
                    or (mask == 6 and ((r * c) % 2 + (r * c) % 3) % 2 == 0)
                    or (mask == 7 and ((r + c) % 2 + (r * c) % 3) % 2 == 0)
                )
                if invert:
                    cand[r][c] ^= 1

        fmt = _FORMAT_L[mask]
        # Copy 1 (around top-left finder): bits 14..9 at (8,0..5), 8 at (8,7), 7 at (8,8), 6 at (7,8), 5..0 at (5..0,8)
        for i in range(6):
            cand[8][i] = (fmt >> (14 - i)) & 1
            cand[5 - i][8] = (fmt >> (5 - i)) & 1
        cand[8][7] = (fmt >> 8) & 1
        cand[8][8] = (fmt >> 7) & 1
        cand[7][8] = (fmt >> 6) & 1
        # Copy 2 (bottom-left vertical 14..8, top-right horizontal 7..0)
        for i in range(7):
            cand[size - 1 - i][8] = (fmt >> (14 - i)) & 1
        for i in range(8):
            cand[8][size - 8 + i] = (fmt >> (7 - i)) & 1

        # Score rule 1 (consecutive runs) + rule 3 balance
        pen = 0
        dark = sum(sum(r) for r in cand)
        for r in range(size):
            run = 1
            for c in range(1, size):
                if cand[r][c] == cand[r][c - 1]:
                    run += 1
                    if run == 5:
                        pen += 3
                    elif run > 5:
                        pen += 1
                else:
                    run = 1
        for c in range(size):
            run = 1
            for r in range(1, size):
                if cand[r][c] == cand[r - 1][c]:
                    run += 1
                    if run == 5:
                        pen += 3
                    elif run > 5:
                        pen += 1
                else:
                    run = 1
        pen += abs((dark * 100 // (size * size)) - 50) * 2
        if pen < best_pen:
            best_pen = pen
            best_mask = mask
            best_grid = cand

    return best_grid

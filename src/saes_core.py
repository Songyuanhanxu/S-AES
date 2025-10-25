"""
本模块实现了S-AES算法的核心功能，包括基本的加密/解密算法和工具函数。
"""
from typing import List, Tuple

# 4-bit S-box (常用 S-AES S-box)
SBOX = [
    0x9, 0x4, 0xA, 0xB,
    0xD, 0x1, 0x8, 0x5,
    0x6, 0x2, 0x0, 0x3,
    0xC, 0xE, 0xF, 0x7
]

# 逆S-box，用于解密
INV_SBOX = [SBOX.index(i) for i in range(16)]

# GF(2^4) 模多项式：x^4 + x + 1 -> 0b10011 (0x13) 常见 S-AES 设定
IRR_POLY = 0x13


# GF(2^4) 有限域运算
def xtime_4bit(a: int) -> int:
    """在 GF(2^4) 中乘以 x（2），返回 4-bit"""
    a &= 0xF
    res = a << 1
    if (a & 0x8) != 0:
        res ^= IRR_POLY
    return res & 0xF

def gf4_mul(a: int, b: int) -> int:
    """在 GF(2^4) 中乘法（a, b 为 0..15）"""
    res = 0
    for i in range(4):
        if (b >> i) & 1:
            res ^= a << i
    # reduce mod IRR_POLY
    # degree up to 6, reduce
    for deg in range(7, 3, -1):
        if res & (1 << deg):
            res ^= IRR_POLY << (deg - 4)
    return res & 0xF


# 状态/字节（nibble）操作
def split_to_nibbles(block16: int) -> List[int]:
    """把 16-bit 分组分成 4 个 nibble（从高到低）"""
    return [(block16 >> 12) & 0xF, (block16 >> 8) & 0xF, (block16 >> 4) & 0xF, block16 & 0xF]

def nibbles_to_block(nibs: List[int]) -> int:
    """把 4 个 nibble 组装成 16-bit"""
    return ((nibs[0] & 0xF) << 12) | ((nibs[1] & 0xF) << 8) | ((nibs[2] & 0xF) << 4) | (nibs[3] & 0xF)

def sub_nibbles(nibs: List[int]) -> List[int]:
    """半字节代替：使用S-box替换每个nibble"""
    return [SBOX[n] for n in nibs]

def inv_sub_nibbles(nibs: List[int]) -> List[int]:
    """逆半字节代替：使用逆S-box替换每个nibble"""
    return [INV_SBOX[n] for n in nibs]

def shift_rows(nibs: List[int]) -> List[int]:
    """行位移：交换状态矩阵的第二行元素"""
    return [nibs[0], nibs[1], nibs[3], nibs[2]]

def inv_shift_rows(nibs: List[int]) -> List[int]:
    """逆行位移"""
    return [nibs[0], nibs[1], nibs[3], nibs[2]]  # 自反（因为 2x2 的交换）

def mix_columns(nibs: List[int]) -> List[int]:
    """列混淆"""
    a0, a1, a2, a3 = nibs
    # columns: [a0 a2]^T and [a1 a3]^T
    b0 = gf4_mul(1, a0) ^ gf4_mul(4, a2)
    b2 = gf4_mul(4, a0) ^ gf4_mul(1, a2)
    b1 = gf4_mul(1, a1) ^ gf4_mul(4, a3)
    b3 = gf4_mul(4, a1) ^ gf4_mul(1, a3)
    return [b0, b1, b2, b3]

def inv_mix_columns(nibs: List[int]) -> List[int]:
    """逆列混淆"""
    a0, a1, a2, a3 = nibs
    b0 = gf4_mul(9, a0) ^ gf4_mul(2, a2)
    b2 = gf4_mul(2, a0) ^ gf4_mul(9, a2)
    b1 = gf4_mul(9, a1) ^ gf4_mul(2, a3)
    b3 = gf4_mul(2, a1) ^ gf4_mul(9, a3)
    return [b0, b1, b2, b3]


# 密钥扩展（16-bit -> round keys）
def rot_nibble(byte8: int) -> int:
    """4-bit 左循环"""
    return ((byte8 << 4) & 0xF0) | ((byte8 >> 4) & 0x0F)

def key_expansion_16bit(key16: int) -> List[int]:
    """
    从 16-bit 主密钥产生三个 16-bit round keys:
    返回 [K0, K1, K2]
    """
    # 把 key 分成两个字（8 bit each）
    w0 = (key16 >> 8) & 0xFF
    w1 = key16 & 0xFF
    # rcon 常数（每 round 的 8-bit 常数）
    rcon = [0x80, 0x30]
    w = [w0, w1]
    
    # 更保守的逐 nibble 计算
    def sub_byte(b):
        return (SBOX[(b >> 4) & 0xF] << 4) | SBOX[b & 0xF]
    
    # 扩展到 w2..w5
    w2 = w0 ^ sub_byte(((w1 << 4) & 0xF0) | ((w1 >> 4) & 0x0F)) ^ 0x80
    w3 = w2 ^ w1
    w4 = w2 ^ sub_byte(((w3 << 4) & 0xF0) | ((w3 >> 4) & 0x0F)) ^ 0x30
    w5 = w4 ^ w3
    
    # 生成三个轮密钥
    K0 = ((w0 << 8) | w1) & 0xFFFF
    K1 = ((w2 << 8) | w3) & 0xFFFF
    K2 = ((w4 << 8) | w5) & 0xFFFF
    
    return [K0, K1, K2]


# 加密 / 解密 单分组
def add_round_key(state_nibs: List[int], round_key16: int) -> List[int]:
    """密钥加：将轮密钥与状态进行异或操作"""
    wk = split_to_nibbles(round_key16)
    return [s ^ k for s, k in zip(state_nibs, wk)]

def block_encode(block16: int, key16: int) -> int:
    """
    单字节加密：
    参数:
        block16: 16位明文块
        key16: 16位密钥
    返回:
        16位密文块
    """
    round_keys = key_expansion_16bit(key16)  # K0,K1,K2
    s = split_to_nibbles(block16)
    
    # initial round
    s = add_round_key(s, round_keys[0])
    
    # round 1: SubNib, ShiftRows, MixColumns, AddRoundKey
    s = sub_nibbles(s)
    s = shift_rows(s)
    s = mix_columns(s)
    s = add_round_key(s, round_keys[1])
    
    # round 2: SubNib, ShiftRows, AddRoundKey (no mix)
    s = sub_nibbles(s)
    s = shift_rows(s)
    s = add_round_key(s, round_keys[2])
    
    return nibbles_to_block(s)

def block_decode(cipher16: int, key16: int) -> int:
    """
    单字节解密：
    参数:
        cipher16: 16位密文块
        key16: 16位密钥
    返回:
        16位明文块
    """
    round_keys = key_expansion_16bit(key16)
    s = split_to_nibbles(cipher16)
    
    # inverse last round
    s = add_round_key(s, round_keys[2])
    s = inv_shift_rows(s)
    s = inv_sub_nibbles(s)
    
    # inverse round 1
    s = add_round_key(s, round_keys[1])
    s = inv_mix_columns(s)
    s = inv_shift_rows(s)
    s = inv_sub_nibbles(s)
    
    # initial addRoundKey
    s = add_round_key(s, round_keys[0])
    
    return nibbles_to_block(s)

# 辅助：格式转换
def int_to_hex16(i: int) -> str:
    """将16位整数转换为4位十六进制字符串"""
    return f"{i:04X}"

def hex16_to_int(s: str) -> int:
    """将4位十六进制字符串转换为16位整数"""
    return int(s, 16) & 0xFFFF

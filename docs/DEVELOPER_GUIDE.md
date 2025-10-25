# S-AES 开发手册

## 项目架构

S-AES项目采用模块化设计，主要包含以下组件：

```
SAES/
├── src/                     # 源代码目录
│   ├── __init__.py          # Python包标识
│   ├── saes_core.py         # S-AES核心算法实现
│   ├── saes_utils.py        # 扩展功能（多重加密、CBC模式等）
│   └── saes_web.py          # Flask Web服务器
├── static/                  # 静态文件目录
├── templates/               # 模板目录
├── saes_main.py             # 主程序入口
└── README.md                # 项目说明文档
```

## 核心模块API文档

### 1. saes_core.py

这个模块实现了S-AES的基本算法组件，包括S盒、密钥扩展和基本加解密操作。

#### 常量

```python
# S盒和逆S盒
SBOX = [0x9, 0x4, 0xA, 0xB, 0xD, 0x1, 0x8, 0x5, 0x6, 0x2, 0x0, 0x3, 0xC, 0xE, 0xF, 0x7]
INV_SBOX = [0xA, 0x5, 0x9, 0xB, 0x1, 0x7, 0x8, 0xF, 0x6, 0x0, 0x2, 0x3, 0xC, 0x4, 0xD, 0xE]
```

#### 工具函数

```python
def int_to_hex16(n: int) -> str:
    """
    将整数转换为4位十六进制字符串
    
    参数:
        n: 要转换的整数 (0-0xFFFF)
        
    返回:
        4位十六进制字符串，如"1A2B"
    """

def hex16_to_int(hex_str: str) -> int:
    """
    将4位十六进制字符串转换为整数
    
    参数:
        hex_str: 十六进制字符串，如"1A2B"
        
    返回:
        对应的整数值
    """

def split_to_nibbles(block16: int) -> tuple:
    """
    将16位块分割为4个4位半字节
    
    参数:
        block16: 16位整数
        
    返回:
        包含4个半字节的元组(n0,n1,n2,n3)
    """

def nibbles_to_block(n0: int, n1: int, n2: int, n3: int) -> int:
    """
    将4个4位半字节组合为16位块
    
    参数:
        n0,n1,n2,n3: 4个4位半字节
        
    返回:
        组合后的16位整数
    """
```

#### 核心加密组件

```python
def sub_nibbles(block16: int) -> int:
    """
    半字节代替：使用S盒替换4个半字节
    
    参数:
        block16: 16位输入块
        
    返回:
        替换后的16位块
    """

def inv_sub_nibbles(block16: int) -> int:
    """
    逆半字节代替：使用逆S盒替换4个半字节
    
    参数:
        block16: 16位输入块
        
    返回:
        替换后的16位块
    """

def shift_rows(block16: int) -> int:
    """
    行位移：交换第二行的两个半字节
    
    参数:
        block16: 16位输入块
        
    返回:
        位移后的16位块
    """

def mix_columns(block16: int) -> int:
    """
    列混淆：在GF(2^4)上进行矩阵乘法
    
    参数:
        block16: 16位输入块
        
    返回:
        混淆后的16位块
    """

def inv_mix_columns(block16: int) -> int:
    """
    逆列混淆：在GF(2^4)上进行逆矩阵乘法
    
    参数:
        block16: 16位输入块
        
    返回:
        混淆后的16位块
    """

def key_expansion_16bit(key16: int) -> list:
    """
    16位密钥扩展，生成3个轮密钥
    
    参数:
        key16: 16位主密钥
        
    返回:
        包含3个轮密钥的列表[k0,k1,k2]
    """

def add_round_key(block16: int, round_key: int) -> int:
    """
    轮密钥加：将状态与轮密钥进行异或
    
    参数:
        block16: 16位状态
        round_key: 16位轮密钥
        
    返回:
        异或后的16位结果
    """
```

#### 加解密函数

```python
def block_encode(plaintext16: int, key16: int) -> int:
    """
    S-AES单块加密
    
    参数:
        plaintext16: 16位明文
        key16: 16位密钥
        
    返回:
        16位密文
    """

def block_decode(ciphertext16: int, key16: int) -> int:
    """
    S-AES单块解密
    
    参数:
        ciphertext16: 16位密文
        key16: 16位密钥
        
    返回:
        16位明文
    """
```

### 2. saes_utils.py

这个模块提供了S-AES的扩展功能，包括ASCII字符串处理、多重加密和CBC模式。

#### 辅助函数

```python
def bytes_to_blocks(data: bytes) -> List[int]:
    """
    把字节序列分为16位块
    
    参数:
        data: 输入字节序列
        
    返回:
        16位块列表
    """

def blocks_to_bytes(blocks: List[int]) -> bytes:
    """
    将16位块组合为字节序列
    
    参数:
        blocks: 16位块列表
        
    返回:
        移除填充后的字节序列
    """
```

#### ASCII字符串加解密

```python
def ascii_encode(plaintext: str, key16: int) -> str:
    """
    加密ASCII字符串，返回ASCII字符串（可能是乱码）
    
    参数:
        plaintext: ASCII字符串
        key16: 16位密钥
        
    返回:
        加密后的ASCII字符串
    """

def decrypt_ascii_string(ciphertext: str, key16: int) -> str:
    """
    解密ASCII字符串
    
    参数:
        ciphertext: 加密后的ASCII字符串
        key16: 16位密钥
        
    返回:
        解密后的ASCII字符串
    """
```

#### 多重加密

```python
def double_encode(block16: int, key32: int) -> int:
    """
    双重加密：输入32位密钥(K1|K2)，采用E(K2,E(K1,P))
    
    参数:
        block16: 16位明文块
        key32: 32位密钥(K1|K2)
        
    返回:
        16位密文块
    """

def double_decrypt_block(block16: int, key32: int) -> int:
    """
    双重解密：输入32位密钥(K1|K2)，采用D(K1,D(K2,C))
    
    参数:
        block16: 16位密文块
        key32: 32位密钥(K1|K2)
        
    返回:
        16位明文块
    """

def triple_encrypt_block_32bit(block16: int, key32: int) -> int:
    """
    三重加密: 32位密钥(K1|K2)，采用E(K1,D(K2,E(K1,P)))
    
    参数:
        block16: 16位明文块
        key32: 32位密钥(K1|K2)
        
    返回:
        16位密文块
    """

def triple_decrypt_block_32bit(block16: int, key32: int) -> int:
    """
    三重解密：32位密钥(K1|K2)，采用D(K1,E(K2,D(K1,C)))
    
    参数:
        block16: 16位密文块
        key32: 32位密钥(K1|K2)
        
    返回:
        16位明文块
    """

def triple_encrypt_block_48bit(block16: int, key48: int) -> int:
    """
    三重加密：48位密钥K1|K2|K3，采用E(K3,E(K2,E(K1,P)))
    
    参数:
        block16: 16位明文块
        key48: 48位密钥(K1|K2|K3)
        
    返回:
        16位密文块
    """

def triple_decrypt_block_48bit(block16: int, key48: int) -> int:
    """
    三重解密：48位密钥K1|K2|K3，采用D(K1,D(K2,D(K3,C)))
    
    参数:
        block16: 16位密文块
        key48: 48位密钥(K1|K2|K3)
        
    返回:
        16位明文块
    """
```

#### 中间相遇攻击

```python
def mitm_attack(plaintext: int, ciphertext: int) -> List[Tuple[int,int]]:
    """
    已知(P,C)，寻找所有可能(K1,K2)使得E(K2,E(K1,P))=C
    
    参数:
        plaintext: 已知明文
        ciphertext: 对应的密文
        
    返回:
        可能的(K1,K2)密钥对列表
    """
```

#### CBC模式

```python
def encrypt_cbc(plaintext_bytes: bytes, key16: int, iv16: Optional[int] = None) -> Tuple[bytes, int]:
    """
    CBC模式加密：密码分组链模式
    
    参数:
        plaintext_bytes: 明文字节序列
        key16: 16位密钥
        iv16: 初始向量(可选)
        
    返回:
        (密文字节序列, 初始向量)
    """

def decrypt_cbc(cipher_bytes: bytes, key16: int, iv16: int) -> bytes:
    """
    CBC解密
    
    参数:
        cipher_bytes: 密文字节序列
        key16: 16位密钥
        iv16: 初始向量
        
    返回:
        明文字节序列
    """
```

### 3. saes_web.py

这个模块实现了基于Flask的Web界面，提供了API端点和Web服务器功能。

#### 主要函数

```python
def start_web_app(host='127.0.0.1', port=5000, debug=False):
    """
    启动Web应用
    
    参数:
        host: 主机地址
        port: 端口号
        debug: 是否启用调试模式
    """
```

#### API端点

```
/api/encrypt_block - 单块加密
/api/decrypt_block - 单块解密
/api/encrypt_text - ASCII文本加密
/api/decrypt_text - ASCII文本解密
/api/double_encrypt - 双重加密
/api/double_decrypt - 双重解密
/api/triple_encrypt - 三重加密
/api/triple_decrypt - 三重解密
/api/encrypt_cbc - CBC模式加密
/api/decrypt_cbc - CBC模式解密
/api/mitm_attack - 中间相遇攻击
```

### 4. saes_main.py

这个模块是程序的主入口，提供了命令行界面和交互式模式。

#### 主要函数

```python
def interactive_mode():
    """
    启动交互式模式，提供菜单选项
    """

def main():
    """
    主函数，处理命令行参数
    """
```

## 开发指南

### 1. 扩展新功能

要向S-AES添加新功能，请遵循以下步骤：

1. 在适当的模块中实现核心功能（通常是`saes_utils.py`）
2. 在`saes_web.py`中添加新的API端点
3. 在`saes_main.py`的交互式菜单中添加新选项
4. 更新`templates/index.html`添加新的UI组件
5. 在`static/js/app.js`中添加相应的前端处理逻辑

### 2. 修改现有功能

修改现有功能时，请确保同时更新以下组件：

1. 核心实现（`saes_core.py`或`saes_utils.py`）
2. Web API（`saes_web.py`）
3. 交互式界面（`saes_main.py`）
4. 前端界面（`templates/index.html`和`static/js/app.js`）

### 3. 测试指南

开发新功能或修改现有功能后，应进行以下测试：

1. **单元测试**：测试各个函数的正确性
2. **集成测试**：测试各模块之间的交互
3. **Web界面测试**：测试Web API和前端界面
4. **交互式界面测试**：测试命令行交互功能

### 4. 代码风格

请遵循以下代码风格指南：

1. 使用4个空格进行缩进
2. 函数和方法应有清晰的文档字符串
3. 变量名使用小写字母和下划线
4. 常量使用大写字母
5. 类名使用驼峰命名法

### 5. 性能优化

对于性能敏感的操作（如中间相遇攻击），可以考虑以下优化：

1. 使用更高效的数据结构（如哈希表）
2. 实现并行处理
3. 使用缓存减少重复计算

## 示例：添加新功能

下面是添加新功能的示例流程：

### 步骤1：在saes_utils.py中实现核心功能

```python
def new_encryption_mode(plaintext: str, key16: int) -> str:
    """
    新的加密模式
    
    参数:
        plaintext: 明文
        key16: 16位密钥
        
    返回:
        密文
    """
    # 实现新功能
    return encrypted_result
```

### 步骤2：在saes_web.py中添加API端点

```python
@app.route('/api/new_encryption', methods=['POST'])
def api_new_encryption():
    """API: 新的加密模式"""
    try:
        data = request.get_json()
        text = data.get('text', '')
        key_hex = data.get('key', '')
        
        # 验证输入
        if not text or not key_hex:
            return jsonify({'error': '文本和密钥不能为空'}), 400
            
        try:
            key = hex16_to_int(key_hex)
        except ValueError:
            return jsonify({'error': '输入格式错误'}), 400
            
        # 执行新功能
        result = new_encryption_mode(text, key)
        
        return jsonify({
            'result': result,
            'key': key_hex
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
```

### 步骤3：在saes_main.py中添加交互式选项

```python
# 在interactive_mode函数中添加新选项
print("13. 新加密模式")

# 添加处理逻辑
elif choice == '13':
    text = input("请输入文本: ")
    key = input("请输入16位十六进制密钥: ")
    try:
        k = hex16_to_int(key)
        result = new_encryption_mode(text, k)
        print(f"\n加密结果: {result}")
    except Exception as e:
        print(f"\n错误: {str(e)}")
```

### 步骤4：更新前端界面

在`templates/index.html`中添加新的卡片组件，并在`static/js/app.js`中添加相应的处理逻辑。

## 常见问题解答

### 1. 如何修改S盒？

S盒定义在`saes_core.py`中的`SBOX`和`INV_SBOX`常量。修改这些值会改变算法的行为，但请确保`INV_SBOX`是`SBOX`的逆，否则解密将无法正确工作。

### 2. 如何优化中间相遇攻击？

中间相遇攻击在`saes_utils.py`中实现。可以通过以下方式优化：

1. 使用更高效的数据结构存储中间值
2. 实现并行处理，同时计算多个密钥
3. 使用预计算表减少重复计算

### 3. 如何添加新的工作模式？

要添加新的工作模式（如CTR或GCM），请按照以下步骤操作：

1. 在`saes_utils.py`中实现新的工作模式函数
2. 在`saes_web.py`中添加新的API端点
3. 在`saes_main.py`中添加新的交互式选项
4. 更新前端界面

## 联系与支持

如有开发相关问题或建议，请联系作者邮箱。

# S-AES 实验工具

## 项目概述

S-AES（Simplified Advanced Encryption Standard）是一种教学用途的简化AES算法，使用16位明文/密文块和16位密钥。本项目实现了S-AES算法的完整功能，包括基本加密解密、多重加密、CBC模式和中间相遇攻击等功能，并提供了Web界面和命令行界面。

## 功能特性

本项目实现了以下五关的功能要求：

### 第1关：基本测试

- 提供交互端和web端
![交互端](./screenshots/interactive.png)
![Web启动](./screenshots/web1.png)
![Web白天界面](./screenshots/web2.png)
![Web暗黑模式](./screenshots/web3.png)
- 实现标准S-AES算法的加密与解密
- 支持16bit明文、16bit密钥，输出16bit密文
![单字节加密](./screenshots/basic_encode.png)
![单字节解密](./screenshots/basic_decode.png)

### 第2关：交叉测试

- S-AES算法使用相同算法流程和转换单元，确保在不同小组的AES算法系统上产生相同结果
- 其他小组的加密结果
![其他小组](./screenshots/Cross_encode_others.png)
- 我们小组的加密结果,以及解密结果
![我们小组加密](./screenshots/Cross_encode.png)
![我们小组解密](./screenshots/Cross_decode.png)


### 第3关：扩展功能

- 支持ASCII编码字符串的加密与解密
- 按2字节分组处理任意长度的文本
- 加密后输出ASCII字符串（可能是乱码）
![ASCII加密](./screenshots/ASCII_encode.png)
![ASCII解密](./screenshots/ASCII_decode.png)

### 第4关：多重加密

- 双重加密解密：使用32位密钥(K1|K2)进行双重加密解密
![双重加密:E(K2,E(K1,P))](./screenshots/double_encode.png)
![双重解密:D(K1,D(K2,C))](./screenshots/double_decode.png)

- 中间相遇攻击：实现针对双重加密的中间相遇攻击
![中间相遇攻击](./screenshots/mitm_attack.png)

- 三重加密解密：支持两种密钥模式(32bit,48bit)
- 32bit：使用32位密钥(K1|K2)
![三重加密32bit:E(K1,D(K2,E(K1,P)))](./screenshots/triple32_endoce.png)
![三重解密32bit:D(K1,E(K2,D(K1,C)))](./screenshots/triple32_decode.png)
- 48bit：使用48位密钥(K1|K2|K3)
![三重加密48bit:E(K3,E(K2,E(K1,P)))](./screenshots/triple48_encode.png)
![三重解密48bit:D(K1,D(K2,D(K3,C)))](./screenshots/triple48_decode.png)

### 第5关：工作模式

- 实现CBC（密码分组链）模式，对较长明文消息进行加密
![CBC加密](./screenshots/CBC_encode.png)
![CBC解密](./screenshots/CBC_decode.png)
- 支持初始向量(IV)的生成
![IV生成](./screenshots/IV_gen.png)
- 在CBC模式下进行加密，并尝试对密文分组进行替换或修改，然后进行解密。
在这个例子中，我将开头的F替换为E后，第一个块（对应"All"）被损坏为乱码，但后面的内容" of us have a bright future"保持完好
这证明了CBC模式下密文篡改的影响是局部的，只会影响被修改的块和下一个块的对应位置，而不会影响整个消息。这种特性使得CBC模式在某些情况下比ECB模式更安全，但仍然需要额外的完整性保护机制
![将开头的F替换为E](./screenshots/CBC_switch.png)
![删除开头的16字节](./screenshots/CBC_delete.png)

### 环境要求

- Python 3.7+
- Flask (用于Web界面)

### 安装依赖

```bash
pip install flask
```

### 运行方式

#### 1. Web界面

```bash
python saes_main.py --web
```

然后在浏览器中访问 `http://127.0.0.1:5000/`

#### 2. 交互式命令行

```bash
python saes_main.py -i
```

或直接运行：

```bash
python saes_main.py
```

## 项目结构

```
SAES/
├── src/                     # 源代码目录
│   ├── __init__.py          # Python包标识
│   ├── saes_core.py         # S-AES核心算法实现
│   ├── saes_utils.py        # 扩展功能（多重加密、CBC模式等）
│   └── saes_web.py          # Flask Web服务器
├── static/                  # 静态文件目录
│   ├── css/                 # 样式表
│   │   ├── main.css         # 主样式表
│   │   └── dark-mode.css    # 暗黑模式样式
│   └── js/                  # JavaScript文件
│       ├── app.js           # 主脚本
│       └── animations.js    # 动画效果   
├── templates/               # 模板目录
│   └── index.html           # Web界面模板
├── saes_main.py             # 主程序入口
└── README.md                # 项目说明文档
```

## 技术细节

### S-AES算法参数

- **分组长度**: 16位
- **密钥长度**: 16位
- **轮数**: 2轮
- **S-盒**: 4位输入/输出的非线性替代表
- **列混淆矩阵**: 在GF(2^4)上的矩阵乘法

### 核心操作

- **密钥加**: 轮密钥与状态进行异或
- **半字节代替**: 使用S-盒进行非线性替换
- **行位移**: 交换状态矩阵的元素
- **列混淆**: 在GF(2^4)上进行矩阵乘法增加扩散性

### 多重加密

- **双重加密**: E(K2,E(K1,P))
- **双重解密**：D(K1,D(K2,C))
- **三重加密32bit**:E(K1,D(K2,E(K1,P)))
- **三重解密32bit**:D(K1,E(K2,D(K1,C)))
- **三重加密48bit**:E(K3,E(K2,E(K1,P)))
- **三重解密48bit**:D(K1,D(K2,D(K3,C)))

### 中间相遇攻击

- 针对双重加密的攻击方法
- 时间复杂度降低
- 存储所有可能的中间值，寻找匹配点

### CBC模式

- 使用初始向量(IV)增加随机性
- 每个分组与前一个密文分组异或后再加密
- 提供密文篡改测试功能，展示CBC模式的扩散特性


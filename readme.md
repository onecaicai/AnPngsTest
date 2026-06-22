## 图片隐写实验工具

明文 → AES-GCM 加密 → LSB 嵌入 PNG → 接收端逆向提取。即使有人怀疑图里藏了东西并扒出数据，没有口令也只是一堆密文。

---

### 文件结构

```
stego.py    核心工具（CLI）
server.py   Web 服务（手机/浏览器访问）
```

---

### 安装依赖

```bash
pip install Pillow numpy cryptography flask
```

---

### CLI 用法

```bash
# 估算一张图能藏多少内容
python stego.py capacity cover.png

# 嵌入消息（支持中文）
python stego.py embed cover.png "要隐藏的消息" out.png -p 口令

# 从文件嵌入
python stego.py embed cover.png --file msg.txt out.png -p 口令

# 提取消息
python stego.py extract out.png -p 口令

# 可视化 LSB 平面（看隐写痕迹）
python stego.py lsb out.png lsb_view.png
```

---

### Web 服务（手机 / 浏览器）

```bash
python server.py
```

启动后终端会打印本机 IP，手机和电脑连同一 Wi-Fi 后用浏览器打开即可。支持四个功能：嵌入、提取、容量估算、LSB 可视化。

**注意**：口令框禁用了浏览器自动填充，旁边有「显示/隐藏」按钮，嵌入前建议点显示确认口令无误。

---

### 数据格式

嵌入到像素 LSB 的字节流结构：

```
MAGIC(4) | salt(16) | nonce(12) | payload_len(4) | ciphertext+tag(N)
```

- **MAGIC**：`STG1`，用于识别是否含隐写内容
- **salt**：随机生成，scrypt 派生密钥用
- **nonce**：随机生成，AES-GCM 用
- **ciphertext+tag**：AES-GCM 加密结果，含 16 字节认证标签

---

### 关键特性

**加密**：scrypt（n=2¹⁴）派生密钥，AES-GCM 认证加密。口令错误时认证标签校验直接失败，不会返回任何内容。

**隐写**：每个像素值最低位替换为 payload 的一个 bit，像素最大变化 ±1，肉眼无法分辨。

**必须用 PNG**：JPEG 重压缩会破坏 LSB，经过微信、微博等平台转发后数据必然损毁。只能走无损渠道（原图发送、网盘、PNG 图床）。

**容量与隐蔽性**：用满容量时整张图 LSB 呈均匀随机噪点，隐写分析可轻易识破。建议只用 10% 以内的容量。

---

### 实验方向

1. **错误口令验证**：嵌入后用错误口令提取，触发 AES-GCM `InvalidTag`，验证加密层独立性
2. **平台压缩测试**：把生成的 PNG 发到微信再下载，尝试提取，验证 LSB 被压缩破坏
3. **LSB 平面观察**：用 `lsb` 命令对比嵌入前后，观察噪点区域边界
4. **容量极限测试**：嵌入 10 字节 vs 嵌满，对比 LSB 平面差异

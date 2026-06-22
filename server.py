#!/usr/bin/env python3
import io
import os
import struct
import tempfile
import numpy as np
from PIL import Image
from flask import Flask, request, send_file, jsonify

# 直接复用 stego.py 的核心逻辑
from stego import encrypt, decrypt, embed_lsb, extract_lsb, capacity as calc_capacity, lsb_visualize, HEADER_FIXED

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20MB 上限

HTML = """<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>隐写工具</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, sans-serif; background: #f5f5f7; color: #1d1d1f; padding: 20px; }
  h1 { font-size: 22px; font-weight: 600; margin-bottom: 20px; text-align: center; }
  .tabs { display: flex; gap: 4px; margin-bottom: 20px; background: #e5e5ea; border-radius: 10px; padding: 4px; }
  .tab { flex: 1; padding: 8px; text-align: center; border-radius: 8px; cursor: pointer; font-size: 15px; border: none; background: none; color: #666; }
  .tab.active { background: #fff; color: #000; font-weight: 500; box-shadow: 0 1px 3px rgba(0,0,0,.12); }
  .panel { display: none; }
  .panel.active { display: block; }
  .card { background: #fff; border-radius: 12px; padding: 20px; margin-bottom: 12px; }
  label { display: block; font-size: 13px; color: #666; margin-bottom: 6px; }
  input[type=text], input[type=password], textarea, input[type=file] {
    width: 100%; padding: 10px 12px; border: 1px solid #d1d1d6; border-radius: 8px;
    font-size: 16px; outline: none; -webkit-appearance: none;
  }
  input:focus, textarea:focus { border-color: #007aff; }
  textarea { height: 80px; resize: vertical; }
  button[type=submit] {
    width: 100%; padding: 14px; background: #007aff; color: #fff;
    border: none; border-radius: 10px; font-size: 17px; font-weight: 500; cursor: pointer; margin-top: 8px;
  }
  button[type=submit]:active { background: #0062cc; }
  .result { background: #f0f7ff; border: 1px solid #b3d7ff; border-radius: 10px; padding: 14px; margin-top: 12px; word-break: break-all; }
  .error  { background: #fff0f0; border: 1px solid #ffb3b3; border-radius: 10px; padding: 14px; margin-top: 12px; color: #c00; }
  .info   { font-size: 13px; color: #666; line-height: 1.6; }
  .dl-btn { display: block; width: 100%; padding: 12px; text-align: center; background: #34c759;
            color: #fff; border-radius: 10px; text-decoration: none; font-size: 16px; font-weight: 500; margin-top: 10px; }
  .preview { max-width: 100%; border-radius: 8px; margin-top: 10px; }
  input[type=file] { padding: 8px; }
  .pw-wrap { position: relative; }
  .pw-wrap input { padding-right: 56px; }
  .pw-toggle { position: absolute; right: 10px; top: 50%; transform: translateY(-50%);
               background: none; border: none; color: #007aff; font-size: 13px; cursor: pointer; padding: 4px; }
</style>
</head>
<body>
<h1>图片隐写工具</h1>
<div class="tabs">
  <button class="tab active" onclick="show('embed')">嵌入</button>
  <button class="tab" onclick="show('extract')">提取</button>
  <button class="tab" onclick="show('capacity')">容量</button>
  <button class="tab" onclick="show('lsb')">LSB 可视化</button>
</div>

<!-- 嵌入 -->
<div id="panel-embed" class="panel active">
  <div class="card">
    <label>载体图片（PNG / JPG）</label>
    <input type="file" id="e-img" accept="image/*">
    <label style="margin-top:12px">要隐藏的消息</label>
    <textarea id="e-msg" placeholder="输入任意文字..."></textarea>
    <label style="margin-top:12px">加密口令</label>
    <div class="pw-wrap">
      <input type="password" id="e-pw" placeholder="口令越长越安全" autocomplete="off">
      <button type="button" class="pw-toggle" onclick="togglePw('e-pw',this)">显示</button>
    </div>
    <button type="submit" onclick="doEmbed()">嵌入并下载</button>
  </div>
  <div id="embed-result"></div>
</div>

<!-- 提取 -->
<div id="panel-extract" class="panel">
  <div class="card">
    <label>含隐写的图片</label>
    <input type="file" id="x-img" accept="image/*">
    <label style="margin-top:12px">解密口令</label>
    <div class="pw-wrap">
      <input type="password" id="x-pw" placeholder="输入口令" autocomplete="off">
      <button type="button" class="pw-toggle" onclick="togglePw('x-pw',this)">显示</button>
    </div>
    <button type="submit" onclick="doExtract()">提取消息</button>
  </div>
  <div id="extract-result"></div>
</div>

<!-- 容量 -->
<div id="panel-capacity" class="panel">
  <div class="card">
    <label>图片</label>
    <input type="file" id="c-img" accept="image/*">
    <button type="submit" onclick="doCapacity()">估算容量</button>
  </div>
  <div id="capacity-result"></div>
</div>

<!-- LSB 可视化 -->
<div id="panel-lsb" class="panel">
  <div class="card">
    <label>图片（建议用嵌入后的图）</label>
    <input type="file" id="l-img" accept="image/*">
    <button type="submit" onclick="doLsb()">生成 LSB 平面图</button>
  </div>
  <div id="lsb-result"></div>
</div>

<script>
function show(name) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('panel-' + name).classList.add('active');
  event.target.classList.add('active');
}

async function post(url, form) {
  const r = await fetch(url, { method: 'POST', body: form });
  return r;
}

async function doEmbed() {
  const img = document.getElementById('e-img').files[0];
  const msg = document.getElementById('e-msg').value;
  const pw  = document.getElementById('e-pw').value;
  const el  = document.getElementById('embed-result');
  if (!img || !msg || !pw) { el.innerHTML = '<div class="error">请填写所有字段</div>'; return; }
  el.innerHTML = '<div class="info">处理中...</div>';
  const fd = new FormData();
  fd.append('image', img);
  fd.append('message', msg);
  fd.append('password', pw);
  const r = await post('/api/embed', fd);
  if (r.ok) {
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    el.innerHTML = `<div class="result">嵌入成功！点击下载含隐写的 PNG：<br>
      <a class="dl-btn" href="${url}" download="stego_out.png">下载图片</a></div>`;
  } else {
    const j = await r.json();
    el.innerHTML = `<div class="error">${j.error}</div>`;
  }
}

async function doExtract() {
  const img = document.getElementById('x-img').files[0];
  const pw  = document.getElementById('x-pw').value;
  const el  = document.getElementById('extract-result');
  if (!img || !pw) { el.innerHTML = '<div class="error">请填写所有字段</div>'; return; }
  el.innerHTML = '<div class="info">处理中...</div>';
  const fd = new FormData();
  fd.append('image', img);
  fd.append('password', pw);
  const r = await post('/api/extract', fd);
  const j = await r.json();
  if (r.ok) {
    el.innerHTML = `<div class="result"><b>提取的消息：</b><br>${escHtml(j.message)}</div>`;
  } else {
    el.innerHTML = `<div class="error">${j.error}</div>`;
  }
}

async function doCapacity() {
  const img = document.getElementById('c-img').files[0];
  const el  = document.getElementById('capacity-result');
  if (!img) { el.innerHTML = '<div class="error">请选择图片</div>'; return; }
  const fd = new FormData();
  fd.append('image', img);
  const r = await post('/api/capacity', fd);
  const j = await r.json();
  if (r.ok) {
    el.innerHTML = `<div class="result info">${j.info.replace(/\\n/g,'<br>')}</div>`;
  } else {
    el.innerHTML = `<div class="error">${j.error}</div>`;
  }
}

async function doLsb() {
  const img = document.getElementById('l-img').files[0];
  const el  = document.getElementById('lsb-result');
  if (!img) { el.innerHTML = '<div class="error">请选择图片</div>'; return; }
  el.innerHTML = '<div class="info">处理中...</div>';
  const fd = new FormData();
  fd.append('image', img);
  const r = await post('/api/lsb', fd);
  if (r.ok) {
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    el.innerHTML = `<div class="result">LSB 平面：<br>
      <img src="${url}" class="preview"><br>
      <a class="dl-btn" href="${url}" download="lsb_view.png">下载</a></div>`;
  } else {
    const j = await r.json();
    el.innerHTML = `<div class="error">${j.error}</div>`;
  }
}

function togglePw(id, btn) {
  const el = document.getElementById(id);
  const show = el.type === 'password';
  el.type = show ? 'text' : 'password';
  btn.textContent = show ? '隐藏' : '显示';
}

function escHtml(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
</script>
</body>
</html>"""


def open_image_any(file_storage):
    """接受 JPG/PNG，统一转 RGB numpy array，临时写 PNG 供 stego 用"""
    img = Image.open(file_storage.stream).convert("RGB")
    tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
    img.save(tmp.name, "PNG")
    return tmp.name


@app.route("/")
def index():
    return HTML


@app.route("/api/embed", methods=["POST"])
def api_embed():
    try:
        img_file = request.files["image"]
        message  = request.form["message"]
        password = request.form["password"]

        cover_path = open_image_any(img_file)
        try:
            out_path = cover_path + "_out.png"
            payload  = encrypt(message.encode("utf-8"), password)
            embed_lsb(cover_path, payload, out_path)
            return send_file(out_path, mimetype="image/png",
                             as_attachment=True, download_name="stego_out.png")
        finally:
            os.unlink(cover_path)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except Exception as e:
        return jsonify(error=f"嵌入失败：{e}"), 500


@app.route("/api/extract", methods=["POST"])
def api_extract():
    try:
        img_file = request.files["image"]
        password = request.form["password"]

        cover_path = open_image_any(img_file)
        try:
            raw     = extract_lsb(cover_path)
            message = decrypt(raw, password).decode("utf-8")
            return jsonify(message=message)
        finally:
            os.unlink(cover_path)
    except Exception as e:
        err = str(e)
        if not err or "InvalidTag" in type(e).__name__ or "invalid tag" in err.lower():
            err = "口令错误或图片未隐写（AES-GCM 认证失败）"
        return jsonify(error=err), 400


@app.route("/api/capacity", methods=["POST"])
def api_capacity():
    try:
        img_file = request.files["image"]
        cover_path = open_image_any(img_file)
        try:
            img = Image.open(cover_path).convert("RGB")
            w, h = img.size
            total_bits  = w * h * 3
            usable_bytes = total_bits // 8 - HEADER_FIXED
            plain_max   = usable_bytes - 16
            info = (f"图片尺寸：{w} x {h}\n"
                    f"原始容量：{total_bits} bit = {total_bits//8} 字节\n"
                    f"可藏明文：约 {plain_max} 字节（~{plain_max//2} 个汉字）\n"
                    f"隐蔽建议：建议只用 <10% 容量，即 {plain_max//10} 字节")
            return jsonify(info=info)
        finally:
            os.unlink(cover_path)
    except Exception as e:
        return jsonify(error=str(e)), 500


@app.route("/api/lsb", methods=["POST"])
def api_lsb():
    try:
        img_file   = request.files["image"]
        cover_path = open_image_any(img_file)
        try:
            out_path = cover_path + "_lsb.png"
            lsb_visualize(cover_path, out_path)
            return send_file(out_path, mimetype="image/png")
        finally:
            os.unlink(cover_path)
    except Exception as e:
        return jsonify(error=str(e)), 500


if __name__ == "__main__":
    import socket
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    print(f"\n本机访问：http://127.0.0.1:5001")
    print(f"手机访问：http://{local_ip}:5001  （需同一 Wi-Fi）\n")
    app.run(host="0.0.0.0", port=5001, debug=False)

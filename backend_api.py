#!/usr/bin/env python3
"""
OpenClaw Vulnerability Scanner - Backend API Server
提供 RESTful API 接口供前端调用
"""

import asyncio
import json
import uuid
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS
import sys
import os

# 添加父目录到路径以导入 scanner
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from webui.scanner import VulnScanner

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# 存储扫描任务
scan_tasks = {}
scanner = VulnScanner()

@app.route('/api/health', methods=['GET'])
def health_check():
    """健康检查接口"""
    return jsonify({'status': 'ok', 'timestamp': datetime.now().isoformat()})

@app.route('/api/scan', methods=['POST'])
def start_scan():
    """启动扫描任务"""
    data = request.json
    target = data.get('target', '')
    scan_type = data.get('scan_type', 'quick')
    
    if not target:
        return jsonify({'error': '目标不能为空'}), 400
    
    # 生成任务ID
    task_id = str(uuid.uuid4())
    
    # 初始化任务状态
    scan_tasks[task_id] = {
        'id': task_id,
        'target': target,
        'scan_type': scan_type,
        'status': 'running',
        'progress': 0,
        'results': [],
        'start_time': datetime.now().isoformat(),
        'end_time': None,
        'stats': {
            'total_hosts': 0,
            'vulnerable_hosts': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
    }
    
    # 在后台运行扫描
    def run_scan():
        try:
            results = scanner.scan(
                target, 
                scan_type,
                progress_callback=lambda p: update_progress(task_id, p),
                result_callback=lambda r: add_result(task_id, r)
            )
            scan_tasks[task_id]['status'] = 'completed'
            scan_tasks[task_id]['end_time'] = datetime.now().isoformat()
            scan_tasks[task_id]['progress'] = 100
        except Exception as e:
            scan_tasks[task_id]['status'] = 'failed'
            scan_tasks[task_id]['error'] = str(e)
    
    import threading
    thread = threading.Thread(target=run_scan)
    thread.daemon = True
    thread.start()
    
    return jsonify({'task_id': task_id, 'message': '扫描任务已启动'})

def update_progress(task_id, progress):
    """更新扫描进度"""
    if task_id in scan_tasks:
        scan_tasks[task_id]['progress'] = progress

def add_result(task_id, result):
    """添加扫描结果"""
    if task_id in scan_tasks:
        scan_tasks[task_id]['results'].append(result)
        
        # 更新统计
        severity = result.get('severity', 'info').lower()
        if severity in scan_tasks[task_id]['stats']:
            scan_tasks[task_id]['stats'][severity] += 1
        
        if result.get('is_vulnerable', False):
            scan_tasks[task_id]['stats']['vulnerable_hosts'] += 1
        
        scan_tasks[task_id]['stats']['total_hosts'] += 1

@app.route('/api/scan/<task_id>/status', methods=['GET'])
def get_scan_status(task_id):
    """获取扫描状态"""
    if task_id not in scan_tasks:
        return jsonify({'error': '任务不存在'}), 404
    
    return jsonify(scan_tasks[task_id])

@app.route('/api/scan/<task_id>/results', methods=['GET'])
def get_scan_results(task_id):
    """获取扫描结果"""
    if task_id not in scan_tasks:
        return jsonify({'error': '任务不存在'}), 404
    
    return jsonify({
        'task': scan_tasks[task_id],
        'results': scan_tasks[task_id]['results']
    })

@app.route('/api/scans', methods=['GET'])
def list_scans():
    """列出所有扫描任务"""
    return jsonify(list(scan_tasks.values()))

@app.route('/api/scan/<task_id>/export', methods=['GET'])
def export_report(task_id):
    """导出扫描报告"""
    if task_id not in scan_tasks:
        return jsonify({'error': '任务不存在'}), 404
    
    export_format = request.args.get('format', 'json')
    task = scan_tasks[task_id]
    
    if export_format == 'json':
        filename = f"scan_report_{task_id[:8]}.json"
        filepath = os.path.join('/tmp', filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(task, f, ensure_ascii=False, indent=2)
        return send_file(filepath, as_attachment=True, download_name=filename)
    
    return jsonify({'error': '不支持的导出格式'}), 400

from flask import send_file

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8081, debug=False)
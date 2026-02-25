from flask import Flask, render_template, request, jsonify, send_file
from flask_socketio import SocketIO, emit
import json
import uuid
import os
from datetime import datetime
from scanner import VulnScanner
import threading

app = Flask(__name__)
app.config['SECRET_KEY'] = 'openclaw-vuln-scanner-secret-key'
socketio = SocketIO(app, cors_allowed_origins="*")

# 存储扫描任务状态
scan_tasks = {}
scanner = VulnScanner()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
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
        'status': 'pending',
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
    
    # 启动扫描线程
    thread = threading.Thread(target=run_scan, args=(task_id, target, scan_type))
    thread.daemon = True
    thread.start()
    
    return jsonify({'task_id': task_id, 'message': '扫描任务已启动'})

@app.route('/api/scan/<task_id>/status', methods=['GET'])
def get_scan_status(task_id):
    if task_id not in scan_tasks:
        return jsonify({'error': '任务不存在'}), 404
    
    return jsonify(scan_tasks[task_id])

@app.route('/api/scan/<task_id>/results', methods=['GET'])
def get_scan_results(task_id):
    if task_id not in scan_tasks:
        return jsonify({'error': '任务不存在'}), 404
    
    return jsonify({
        'task': scan_tasks[task_id],
        'results': scan_tasks[task_id]['results']
    })

@app.route('/api/scan/<task_id>/export', methods=['GET'])
def export_report(task_id):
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
    
    elif export_format == 'pdf':
        filename = f"scan_report_{task_id[:8]}.pdf"
        filepath = os.path.join('/tmp', filename)
        scanner.generate_pdf_report(task, filepath)
        return send_file(filepath, as_attachment=True, download_name=filename)
    
    return jsonify({'error': '不支持的导出格式'}), 400

@app.route('/api/scans', methods=['GET'])
def list_scans():
    return jsonify(list(scan_tasks.values()))

def run_scan(task_id, target, scan_type):
    """在后台运行扫描任务"""
    scan_tasks[task_id]['status'] = 'running'
    
    # 发送开始扫描事件
    socketio.emit('scan_started', {'task_id': task_id}, room=None)
    
    try:
        # 执行扫描
        results = scanner.scan(target, scan_type, 
                              progress_callback=lambda p: update_progress(task_id, p),
                              result_callback=lambda r: add_result(task_id, r))
        
        scan_tasks[task_id]['status'] = 'completed'
        scan_tasks[task_id]['end_time'] = datetime.now().isoformat()
        scan_tasks[task_id]['progress'] = 100
        
        # 发送完成事件
        socketio.emit('scan_completed', {
            'task_id': task_id,
            'stats': scan_tasks[task_id]['stats']
        }, room=None)
        
    except Exception as e:
        scan_tasks[task_id]['status'] = 'failed'
        scan_tasks[task_id]['error'] = str(e)
        socketio.emit('scan_failed', {'task_id': task_id, 'error': str(e)}, room=None)

def update_progress(task_id, progress):
    """更新扫描进度"""
    if task_id in scan_tasks:
        scan_tasks[task_id]['progress'] = progress
        socketio.emit('scan_progress', {
            'task_id': task_id,
            'progress': progress
        }, room=None)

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
        
        socketio.emit('scan_result', {
            'task_id': task_id,
            'result': result
        }, room=None)

@socketio.on('connect')
def handle_connect():
    print('Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=8082, debug=True, allow_unsafe_werkzeug=True)
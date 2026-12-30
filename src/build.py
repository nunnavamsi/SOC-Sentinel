from pathlib import Path
import subprocess, json
ROOT=Path(__file__).resolve().parent
for name in ['curriculum.py','assessment.py']:
    subprocess.run(['python3',name],cwd=ROOT,check=True)

def read(name): return (ROOT/name).read_text(encoding='utf-8')
def script_data(name): return read(name).replace('<','\\u003c').replace('\u2028','\\u2028').replace('\u2029','\\u2029')
def inline(name):
    s=read(name)
    if '</script' in s.lower(): raise ValueError(f'Unsafe closing script tag in {name}')
    return s
html=read('index.template.html')
for old,new in [('__CURRICULUM_JSON__',script_data('curriculum.json')),('__ASSESSMENT_JSON__',script_data('assessments.json')),('__ENGINE_JS__',inline('engine.js')),('__SIMULATION_JS__',inline('simulation.js')),('__APP_JS__',inline('app.js'))]:
    assert html.count(old)==1
    html=html.replace(old,new)
(ROOT/'SOC_Sentinel_45_Day_Console.html').write_text(html,encoding='utf-8')
print('Standalone HTML',len(html.encode('utf-8')),'bytes')

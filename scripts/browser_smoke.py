from pathlib import Path
import tempfile, subprocess, shutil, os, time, socket, json, sys
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='ulpf-ui-') as d:
    plugin_dir=Path(d)/'plugins'; shutil.copytree(ROOT/'plugins',plugin_dir)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    env=os.environ | {"ULPF_DB_PATH":d+"/browser.db","ULPF_PLUGIN_DIR":str(plugin_dir)}
    proc=subprocess.Popen([sys.executable,'-m','uvicorn','ulpf.api:app','--host','127.0.0.1','--port',str(port)],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        import httpx
        url=f'http://127.0.0.1:{port}'
        for i in range(60):
            try:
                if httpx.get(url+'/health',timeout=.3,trust_env=False).status_code==200: break
            except httpx.HTTPError: pass
            time.sleep(.2)
        else: raise RuntimeError('Local ULPF server did not become ready')
        with sync_playwright() as p:
            browser=p.chromium.launch()
            page=browser.new_page(viewport={'width':1440,'height':900})
            errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto(url)
            expect(page.locator('#m-plugins')).to_have_text('5')
            page.locator('#judge-demo').click()
            expect(page.locator('#ingest-text')).not_to_have_value('')
            page.locator('#process-batch').click()
            expect(page.locator('#batch-summary')).to_have_text('10 stored · 0 quarantined')
            page.locator('[data-screen="explorer"]').click()
            expect(page.locator('#event-count')).to_have_text('10 events')
            page.locator('#f-action').select_option('DENY')
            page.locator('#apply-filters').click()
            expect(page.locator('#event-count')).to_have_text('5 events')
            page.locator('#events-body tr').first.focus()
            page.keyboard.press('Enter')
            expect(page.locator('#screen-inspector')).to_have_class('screen active')
            expect(page.locator('#raw-hash')).to_contain_text('MATCH')
            page.locator('[data-screen="registry"]').click()
            expect(page.locator('.plugin-card').first).to_be_visible()
            page.locator('.versions-btn').first.click()
            expect(page.locator('.modal-panel')).to_be_visible()
            page.locator('#close-version-modal').click()
            page.locator('[data-screen="onboarding"]').click()
            page.locator('#load-unknown').click()
            expect(page.locator('#mapping-body tr').first).to_be_visible()
            page.locator('#preview-mapping').click()
            expect(page.locator('#preview-status')).to_have_text('Ready for review')
            snapshots=[]
            for width,height in [(1440,900),(390,844)]:
                page.set_viewport_size({'width':width,'height':height})
                for screen in ['overview','ingestion','explorer','inspector','registry','onboarding']:
                    page.locator(f'[data-screen="{screen}"]').click()
                    page.wait_for_timeout(150)
                    data=page.evaluate('() => ({scroll: document.documentElement.scrollWidth, viewport: innerWidth})')
                    snapshots.append([width,screen,data])
            print(json.dumps({'workflow':'PASS', 'page_errors': errors,'viewports':snapshots},indent=2))
            assert not errors
            assert all(item[2]['scroll'] <= item[2]['viewport']+1 for item in snapshots), 'Document overflows viewport; inspect individual screens'
            browser.close()
    finally:
        proc.terminate();proc.wait(timeout=10)

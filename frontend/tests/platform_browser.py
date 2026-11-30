"""End-to-end platform checks against an isolated, migrated PostgreSQL database.
The private fixture configuration comes from PLATFORM_TEST_CONFIG, never production credentials.
"""
import json,os,secrets,shutil
from pathlib import Path
from playwright.sync_api import sync_playwright
config=json.loads(Path(os.environ.get('PLATFORM_TEST_CONFIG','/tmp/luna-platform-test.json')).read_text())
base=os.environ.get('VERIFY_BASE_URL','http://127.0.0.1:3107')
member_password=secrets.token_urlsafe(24)
with sync_playwright() as p:
 browser=p.chromium.launch(executable_path=shutil.which('chromium'),headless=True,args=['--no-sandbox'])
 page=browser.new_page(viewport={'width':1440,'height':1080});errors=[]
 page.on('pageerror',lambda e:errors.append(str(e)))
 page.on('framenavigated',lambda f:print('Page:',f.url,flush=True) if f==page.main_frame else None)
 page.goto(base+'/ownership/machines');page.wait_for_url('**/login');assert page.url==base+'/login'
 assert page.request.get(base+'/api/ownership/machines').status==401
 page.get_by_label('Username',exact=True).fill(config['username']);page.get_by_label('Password',exact=True).fill(config['password'])
 page.get_by_role('button',name='Sign in',exact=True).click();page.get_by_role('heading',name='Operations overview',exact=True).wait_for()
 assert page.get_by_role('link',name='Change password',exact=True).count()==0
 page.goto(base+'/change-password');page.get_by_role('heading',name='Superadmin password',exact=True).wait_for()
 assert page.get_by_label('New password',exact=True).count()==0
 page.goto(base+'/admin');page.get_by_role('button',name='Create user',exact=True).click()
 page.get_by_label('Username',exact=True).fill('browser-member');page.get_by_label('Initial password').fill(member_password)
 for permission in ['Operations dashboard view','Machine ownership view','Ask the Team view','Ask the Team create','Ask the Team edit']:
  page.get_by_label(permission,exact=True).select_option('true')
 page.get_by_role('button',name='Save',exact=True).click();page.get_by_role('cell',name='browser-member',exact=True).wait_for()
 page.goto(base+'/roles');page.get_by_role('button',name='Create role',exact=True).click();page.get_by_label('Role name',exact=True).fill('Browser reader')
 page.get_by_role('row').filter(has=page.get_by_role('cell',name='Machine ownership',exact=True)).get_by_role('checkbox',name='view',exact=True).check()
 page.get_by_role('button',name='Save',exact=True).click();page.get_by_role('cell',name='Browser reader',exact=True).wait_for()
 page.goto(base+'/ownership/machines');page.get_by_role('button',name='Add machine',exact=True).click()
 page.get_by_label('Hostname',exact=True).fill('Browser-Host.');page.get_by_label('POC email(s)',exact=True).fill('ext.browser@rambold.com');assert page.get_by_label('Owner / POC name',exact=True).count()==0;page.get_by_role('button',name='Save ownership').click();page.get_by_role('cell',name='browser-host No evidence recorded').wait_for()
 page.get_by_role('button',name='Bulk entry').click();page.get_by_label('Asset name, followed by contact emails — one asset per row').fill('bulk-host-a,ext.first@rambold.com\nbulk-host-b,ext.second@rambold.com,team@example.com');page.get_by_role('button',name='Save batch').click();page.get_by_text('bulk-host-a',exact=True).wait_for()
 page.get_by_label('Import CSV / Excel').set_input_files({'name':'owners.csv','mimeType':'text/csv','buffer':b'Machine,POC Email,Email 2\nimport-host,ext.alice@rambold.com,team@example.com\n'})
 page.get_by_text('import-host',exact=True).wait_for()

 imported=page.get_by_role('row').filter(has=page.get_by_text('import-host',exact=True))
 imported.get_by_text('ext.alice@rambold.com',exact=True).wait_for()
 page.get_by_label('Import CSV / Excel').set_input_files({'name':'replacement.csv','mimeType':'text/csv','buffer':b'import-host,ext.replacement@rambold.com\n'})
 imported.get_by_text('ext.replacement@rambold.com',exact=True).wait_for()
 assert imported.get_by_text('ext.alice@rambold.com',exact=True).count()==0
 page.get_by_text('0 added · 1 updated · 0 unchanged · 1 contact lists replaced.',exact=True).wait_for()
 page.get_by_label('Filter POC email').fill('ext.replacement');page.get_by_text('1 records',exact=True).wait_for()
 page.get_by_label('Filter POC email').fill('')
 with page.expect_download() as template:page.get_by_role('link',name='Download CSV template',exact=True).click()
 assert template.value.suggested_filename=='machines-ownership-template.csv'
 page.goto(base+'/ownership/domains');page.get_by_role('button',name='Add domain',exact=True).click()
 page.get_by_label('Domain',exact=True).fill('browser.example.com');page.get_by_label('POC email(s)',exact=True).fill('ext.domain@rambold.com')
 assert page.get_by_label('POC email(s)',exact=True).get_attribute('required') is not None
 assert page.get_by_label('Owner / POC name',exact=True).count()==0
 page.get_by_role('button',name='Save ownership',exact=True).click();page.get_by_text('browser.example.com',exact=True).wait_for()
 page.get_by_label('Import CSV / Excel').set_input_files({'name':'domains.csv','mimeType':'text/csv','buffer':b'browser.example.com,ext.newdomain@rambold.com,team@example.com\n'})
 domain=page.get_by_role('row').filter(has=page.get_by_text('browser.example.com',exact=True));domain.get_by_text('ext.newdomain@rambold.com',exact=True).wait_for()
 assert domain.get_by_text('ext.domain@rambold.com',exact=True).count()==0
 page.goto(base+'/ownership/machines')

 for label in ['Export CSV','Export Excel']:
  with page.expect_download() as download:page.get_by_role('link',name=label,exact=True).click()
  assert download.value.failure() is None
 row=page.get_by_role('row').filter(has=page.get_by_text('browser-host',exact=True))
 row.get_by_role('link',name='Ask the Team',exact=True).click();page.get_by_label('Purpose',exact=True).fill('Browser ownership verification')
 page.get_by_role('button',name='Submit request',exact=True).click();page.get_by_role('heading',name='Contribute ownership or a comment').wait_for()
 page.get_by_label('Owner / POC name',exact=True).fill('Browser Owner');page.get_by_label('Emails (comma separated)',exact=True).fill('owner@example.com');page.get_by_label('Source / evidence',exact=True).fill('Team evidence ticket TEST-1')
 page.get_by_role('button',name='Submit contribution',exact=True).click();page.get_by_role('button',name='Verify proposal',exact=True).wait_for()
 page.once('dialog',lambda d:d.accept());page.get_by_role('button',name='Verify proposal',exact=True).click()
 page.get_by_role('heading',name='browser-host · Resolved',exact=True).wait_for()
 page.goto(base+'/notifications');page.get_by_role('link').filter(has_text='Your request is resolved.').wait_for();page.get_by_role('button',name='Mark read').first.click()
 page.goto(base+'/ownership/machines');row=page.get_by_role('row').filter(has=page.get_by_text('browser-host',exact=True));row.get_by_role('cell',name='Confirmed',exact=True).wait_for();row.get_by_role('button',name='History',exact=True).click();page.get_by_text('verified_contribution · browser-admin',exact=True).wait_for()
 page.goto(base+'/audit');page.get_by_label('Filter audit action').fill('requests.proposal_verified');page.get_by_role('cell',name='requests.proposal_verified',exact=True).wait_for()
 for path in ['/','/ownership/machines','/ownership/domains','/requests','/notifications','/admin','/roles','/audit','/security-scan','/upload','/ssl-checker']:
  page.set_viewport_size({'width':390,'height':844});page.goto(base+path);page.wait_for_load_state('networkidle')
  assert page.locator('body').evaluate('(e)=>e.scrollWidth<=innerWidth'),path
 page.get_by_label('Open navigation',exact=True).click();page.get_by_role('link',name='User accounts',exact=True).wait_for();page.get_by_role('button',name='Sign out',exact=True).wait_for()
 page.get_by_label('Open navigation',exact=True).click()
 page.screenshot(path='/tmp/security-operations-mobile.png',full_page=True)
 # Preserve only this disposable session for the existing behavior/layout fixture tests.
 state=Path('/tmp/luna-platform-browser-state.json');page.context.storage_state(path=state);state.chmod(0o600)
 member=browser.new_page(viewport={'width':1440,'height':1080});member.on('pageerror',lambda e:errors.append(str(e)))
 member.goto(base+'/login');member.get_by_label('Username',exact=True).fill('browser-member');member.get_by_label('Password',exact=True).fill(member_password);member.get_by_role('button',name='Sign in',exact=True).click();member.wait_for_url('**/change-password')
 member.get_by_label('Current password',exact=True).fill(member_password);member.get_by_label('New password',exact=True).fill(secrets.token_urlsafe(24));new=member.get_by_label('New password',exact=True).input_value();member.get_by_label('Confirm new password',exact=True).fill(new);member.get_by_role('button',name='Save password').click();member.get_by_role('heading',name='Operations overview',exact=True).wait_for()
 assert member.get_by_role('link',name='Domain ownership',exact=True).count()==0
 assert member.get_by_role('link',name='User accounts',exact=True).count()==0
 member.goto(base+'/admin');member.wait_for_url('**/access-denied')
 assert member.request.get(base+'/api/admin/users').status==403
 assert member.request.get(base+'/api/ownership/domains').status==403
 member.goto(base+'/ownership/machines');member.get_by_role('heading',name='Machine ownership',exact=True).wait_for()
 assert member.get_by_role('button',name='Add machine',exact=True).count()==0
 assert member.get_by_role('link',name='Export CSV',exact=True).count()==0
 assert not errors,errors
 browser.close()
print('Platform browser checks passed: real login/first password, user/role administration, CRUD/import/export, team verification/notifications, audit, permission redirects and responsive routes.')

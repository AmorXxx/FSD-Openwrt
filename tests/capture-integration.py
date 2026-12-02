"""Verify unified package inventory and menu/ACL wiring without making packages."""
import importlib.util,json,tempfile,shutil,subprocess
from pathlib import Path
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('build',root/'scripts/build.py')
build=importlib.util.module_from_spec(spec);spec.loader.exec_module(build)
with tempfile.TemporaryDirectory() as tmp:
 t=Path(tmp)
 for name in ['files','capture','THIRD_PARTY_LICENSES']:
  (t/name).symlink_to(root/name,target_is_directory=True)
 build.ROOT=t
 binary=t/'binary';binary.write_bytes(b'test')
 staged=build.stage(binary,binary)
 for name in ['usr/sbin/fsd-service','usr/sbin/packet-capture','etc/init.d/packet-capture','usr/libexec/rpcd/packet_capture','usr/libexec/packet-capture/ssh-client','www/luci-static/resources/view/fsd/capture-v2.js']:
  assert (staged/name).is_file(),name
 menu=json.loads((staged/'usr/share/luci/menu.d/luci-app-fsd.json').read_text())
 assert {k for k in menu if k.count('/')==2}=={'admin/services/fsd'}
 assert menu['admin/services/fsd/capture']['action']['path']=='fsd/capture-v2'
 acl=json.loads((staged/'usr/share/rpcd/acl.d/luci-app-fsd.json').read_text())['luci-app-fsd']
 assert acl['read']['ubus']['packet_capture']==['status']
 assert 'save_upload' in acl['write']['ubus']['packet_capture']
 assert '/etc/packet-capture/' in (staged/'lib/upgrade/keep.d/luci-app-fsd').read_text()
 inventory='/etc/init.d/fsd-service\n/etc/init.d/packet-capture\n'
 result=subprocess.run(['sed','-n',r'\|^/etc/init.d/packet-capture$|d; \|^/etc/init.d/[^/]*$|p'],input=inventory,text=True,capture_output=True,check=True)
 assert result.stdout.strip()=='/etc/init.d/fsd-service'
 assert not (staged/'etc/packet-capture/config.json').exists()
 assert not (staged/'usr/share/luci/menu.d/luci-app-packet-capture.json').exists()
print('PASS: unified inventory, menu, ACL, config preservation and dual-service upgrade discovery')
# Exercise real lifecycle scripts against a temporary root and mock init services.
import os
for existing,running,enabled in [(False,False,False),(True,True,False),(True,False,True),(True,False,False)]:
 with tempfile.TemporaryDirectory() as tmp:
  t=Path(tmp); log=t/'calls'
  for d in ['etc/init.d','etc/packet-capture','usr/share/luci/menu.d','usr/share/rpcd/acl.d','usr/share/fsd','tmp']:
   (t/d).mkdir(parents=True,exist_ok=True)
  cfg=t/'etc/packet-capture/config.json'
  if existing: cfg.write_text('original config and credentials')
  queue=t/'tmp/mu300-capture/ready';queue.mkdir(parents=True);(queue/'pending.pcap').write_bytes(b'pending')
  for name in ['packet-capture','rpcd','fsd-service']:
   stub=t/'etc/init.d'/name
   stub.write_text(f'''#!/bin/sh
printf '%s %s\\n' '{name}' "$1" >> '{log}'
case "$1" in
 running) exit {0 if running else 1};;
 enabled) exit {0 if enabled else 1};;
esac
exit 0
''');stub.chmod(0o755)
  script=(root/'files/postinst').read_text()
  for prefix in ['/etc/','/usr/','/tmp/']:
   script=script.replace(prefix,str(t)+prefix)
  subprocess.run(['sh','-eu'],input=script,text=True,check=True,capture_output=True,env={**os.environ,'IPKG_INSTROOT':''})
  calls=log.read_text()
  if existing:
   assert cfg.read_text()=='original config and credentials'
   assert 'packet-capture enable\n' not in calls
   assert ('packet-capture restart' in calls)==(running or enabled)
  else:
   assert 'packet-capture enable\n' in calls and 'packet-capture start\n' in calls
  assert (queue/'pending.pcap').read_bytes()==b'pending'
print('PASS: fresh install, running upgrade, boot-enabled upgrade and disabled upgrade preserve data/state')
# Legacy Dropbear keys must keep working even after openssh-client is installed.
with tempfile.TemporaryDirectory() as tmp:
 t=Path(tmp);key=t/'key';calls=t/'calls'
 for name in ['ssh','dbclient']:
  stub=t/name;stub.write_text('#!/bin/sh\nprintf "%s\\n" '+name+' > "'+str(calls)+'"\n');stub.chmod(0o755)
 wrapper=(root/'capture/files/ssh-client').read_text().replace('/etc/packet-capture/id_sftp',str(key)).replace('/usr/bin/ssh',str(t/'ssh')).replace('/usr/bin/dbclient',str(t/'dbclient'))
 for data,expected in [(b'\x00\x00\x00\x0bssh-ed25519binary','dbclient'),(b'-----BEGIN OPENSSH PRIVATE KEY-----\nfixture','ssh')]:
  key.write_bytes(data)
  subprocess.run(['sh'],input=wrapper,text=True,check=True)
  assert calls.read_text().strip()==expected
print('PASS: legacy Dropbear and OpenSSH SFTP key routing')

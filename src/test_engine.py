from sigma_engine import field, condition, selection
e = {'Image': r'C:\Windows\System32\cmd.exe', 'CommandLine': 'cmd /c WHOAMI /priv'}
assert field('Image|endswith', r'\cmd.exe')(e) and not field('Image|endswith', r'\powershell.exe')(e)
assert field('CommandLine|contains|all', ['whoami', '/priv'])(e) and field('CommandLine|contains|windash', ' -priv')(e)
assert field('Image', r'*\system32\\*')(e) and field('Image|startswith', 'C:\\Windows\\')(e) and field('CommandLine|re', r'WHO\w+')(e) and not field('CommandLine|re', r'^who')(e)
assert field('User', None)(e) and field('CommandLine|contains', 'w?oami')(e)
s = {'sel_a': selection({'Image|endswith': 'cmd.exe'}), 'sel_b': selection({'Image|endswith': 'x'}), 'filter': selection({'CommandLine|contains': 'priv'})}
assert condition('1 of sel_*', s)(e) and not condition('all of sel_*', s)(e) and not condition('1 of sel_* and not filter', s)(e) and condition('sel_b or (sel_a and filter)', s)(e)
print('engine tests pass')

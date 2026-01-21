# Cyber Forensic Questions - Answerable from Incident Database

This document contains comprehensive cyber forensic questions that can be answered using the `incident_data.ind` SQLite database. Each question includes SQL queries to retrieve the answer.

---

## Table of Contents

1. [File System Analysis](#file-system-analysis)
2. [Process Analysis](#process-analysis)
3. [User Activity & Accounts](#user-activity--accounts)
4. [Windows Event Logs](#windows-event-logs)
5. [Network Activity](#network-activity)
6. [Device Connections](#device-connections)
7. [Timeline Analysis](#timeline-analysis)
8. [Security Analysis](#security-analysis)
9. [Artifact Analysis](#artifact-analysis)
10. [Web Activity](#web-activity)
11. [Data Access Patterns](#data-access-patterns)
12. [Malware & Suspicious Activity](#malware--suspicious-activity)
13. [System Configuration](#system-configuration)
14. [Account Relationships](#account-relationships)
15. [File Integrity & Hashes](#file-integrity--hashes)

---

## File System Analysis

### 1. What files were created/modified/accessed during a specific time period?

```sql
SELECT 
    obj_id,
    name,
    path,
    datetime(ctime/1000, 'unixepoch') as created_time,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    datetime(atime/1000, 'unixepoch') as accessed_time,
    size,
    md5,
    sha256
FROM tsk_files
WHERE (mtime BETWEEN ? AND ?) 
   OR (atime BETWEEN ? AND ?)
   OR (ctime BETWEEN ? AND ?)
ORDER BY mtime DESC;
```

### 2. What are the largest files on the system?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    md5,
    sha256
FROM tsk_files
WHERE type = 1  -- Regular files
ORDER BY size DESC
LIMIT 100;
```

### 3. What files have specific extensions (e.g., .exe, .dll, .bat, .ps1)?

```sql
SELECT 
    obj_id,
    name,
    path,
    extension,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    md5,
    sha256
FROM tsk_files
WHERE extension IN ('.exe', '.dll', '.bat', '.ps1', '.vbs', '.js')
ORDER BY mtime DESC;
```

### 4. What files are in specific suspicious locations (Temp, AppData, etc.)?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    md5,
    sha256
FROM tsk_files
WHERE path LIKE '%/Temp/%' 
   OR path LIKE '%/AppData/%'
   OR path LIKE '%/Downloads/%'
   OR path LIKE '%/Recent/%'
ORDER BY mtime DESC;
```

### 5. What files have been deleted but are still recoverable?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    meta_flags
FROM tsk_files
WHERE meta_flags & 0x02 = 0x02  -- Deleted flag
ORDER BY mtime DESC;
```

### 6. What files have unusual or mismatched extensions?

```sql
SELECT 
    f.obj_id,
    f.name,
    f.path,
    f.extension,
    f.mime_type,
    f.size,
    datetime(f.mtime/1000, 'unixepoch') as modified_time
FROM tsk_files f
WHERE f.extension IS NOT NULL 
  AND f.mime_type IS NOT NULL
  AND (
    (f.extension = '.exe' AND f.mime_type NOT LIKE '%executable%')
    OR (f.extension = '.pdf' AND f.mime_type NOT LIKE '%pdf%')
    OR (f.extension = '.jpg' AND f.mime_type NOT LIKE '%image%')
  )
ORDER BY f.mtime DESC;
```

### 7. What files were modified in the last 24 hours before collection?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    md5,
    sha256
FROM tsk_files
WHERE mtime > (SELECT MAX(added_date_time) FROM data_source_info) - 86400000
ORDER BY mtime DESC;
```

### 8. What files have no known hash matches (unknown files)?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    md5,
    sha256,
    known
FROM tsk_files
WHERE known = 0
ORDER BY mtime DESC;
```

### 9. What files are in the Recycle Bin?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time
FROM tsk_files
WHERE path LIKE '%$Recycle.Bin%'
ORDER BY mtime DESC;
```

### 10. What files have been accessed but never modified?

```sql
SELECT 
    obj_id,
    name,
    path,
    datetime(atime/1000, 'unixepoch') as accessed_time,
    datetime(mtime/1000, 'unixepoch') as modified_time,
    size
FROM tsk_files
WHERE atime > mtime
ORDER BY atime DESC;
```

---

## Process Analysis

### 11. What processes were running on the system?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    datetime(pi.end_time/1000, 'unixepoch') as end_time,
    pi.pid,
    pi.ppid,
    pi.user_id,
    pi.user_domain,
    pi.elevated_admin_priv,
    pi.observation_type
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
ORDER BY pi.start_time DESC;
```

### 12. What processes were executed with elevated/admin privileges?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.pid,
    pi.user_id,
    pi.user_domain,
    pi.elevated_admin_priv
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.elevated_admin_priv = 1
ORDER BY pi.start_time DESC;
```

### 13. What processes were executed from suspicious locations (Temp, Downloads, etc.)?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.pid,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pc.path LIKE '%/Temp/%'
   OR pc.path LIKE '%/Downloads/%'
   OR pc.path LIKE '%/AppData/Local/%'
   OR pc.path LIKE '%/AppData/Roaming/%'
ORDER BY pi.start_time DESC;
```

### 14. What DLLs were loaded by specific processes?

```sql
SELECT 
    pd.process_instance_obj_id,
    pd.path,
    pd.path_md5,
    pc.name as process_name,
    datetime(pi.start_time/1000, 'unixepoch') as process_start_time
FROM ct_process_dlls pd
JOIN ct_process_instances pi ON pd.process_instance_obj_id = pi.artifact_obj_id
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pc.name = ?  -- Replace with process name
ORDER BY pi.start_time DESC;
```

### 15. What processes have unusual or suspicious command-line arguments?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pc.arguments LIKE '%powershell%'
   OR pc.arguments LIKE '%cmd /c%'
   OR pc.arguments LIKE '%base64%'
   OR pc.arguments LIKE '%download%'
   OR pc.arguments LIKE '%wget%'
   OR pc.arguments LIKE '%curl%'
ORDER BY pi.start_time DESC;
```

### 16. What processes were executed by a specific user?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.pid,
    pi.user_id,
    pi.user_domain
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.user_id = ?  -- Replace with username
ORDER BY pi.start_time DESC;
```

### 17. What processes have parent-child relationships (process tree)?

```sql
SELECT 
    child.artifact_obj_id as child_id,
    child_pc.name as child_name,
    child.pid as child_pid,
    parent.artifact_obj_id as parent_id,
    parent_pc.name as parent_name,
    parent.pid as parent_pid,
    datetime(child.start_time/1000, 'unixepoch') as child_start_time
FROM ct_process_instances child
JOIN ct_process_config child_pc ON child.process_config_obj_id = child_pc.artifact_obj_id
LEFT JOIN ct_process_instances parent ON child.parent_obj_id = parent.artifact_obj_id
LEFT JOIN ct_process_config parent_pc ON parent.process_config_obj_id = parent_pc.artifact_obj_id
ORDER BY child.start_time DESC;
```

### 18. What processes were executed during a specific time window?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    datetime(pi.end_time/1000, 'unixepoch') as end_time,
    pi.pid,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.start_time BETWEEN ? AND ?  -- Replace with timestamps
ORDER BY pi.start_time DESC;
```

### 19. What processes have the longest execution times?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    datetime(pi.end_time/1000, 'unixepoch') as end_time,
    (pi.end_time - pi.start_time) / 1000.0 as duration_seconds,
    pi.pid,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.end_time IS NOT NULL AND pi.end_time > pi.start_time
ORDER BY duration_seconds DESC;
```

### 20. What processes were observed via LiveSnapshot vs LocalTrace?

```sql
SELECT 
    pi.observation_type,
    COUNT(*) as count,
    pc.name,
    pc.path
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
GROUP BY pi.observation_type, pc.name, pc.path
ORDER BY count DESC;
```

---

## User Activity & Accounts

### 21. What user accounts exist on the system?

```sql
SELECT 
    os_account_obj_id,
    login_name,
    full_name,
    addr as sid,
    type,
    datetime(created_date/1000, 'unixepoch') as created_date,
    status
FROM tsk_os_accounts
ORDER BY login_name;
```

### 22. What files were accessed by a specific user?

```sql
SELECT 
    uad.artifact_obj_id,
    uad.user_id,
    uad.user_domain,
    uad.path,
    datetime(uad.access_date/1000, 'unixepoch') as access_date,
    datetime(uad.max_last_access_date/1000, 'unixepoch') as max_access_date
FROM ct_user_accessed_data uad
WHERE uad.user_id = ?  -- Replace with username
ORDER BY uad.access_date DESC;
```

### 23. What are the most recently accessed files by any user?

```sql
SELECT 
    uad.artifact_obj_id,
    uad.user_id,
    uad.user_domain,
    uad.path,
    datetime(uad.max_last_access_date/1000, 'unixepoch') as max_access_date
FROM ct_user_accessed_data uad
ORDER BY uad.max_last_access_date DESC
LIMIT 100;
```

### 24. What user accounts have been created recently?

```sql
SELECT 
    os_account_obj_id,
    login_name,
    full_name,
    addr as sid,
    datetime(created_date/1000, 'unixepoch') as created_date
FROM tsk_os_accounts
WHERE created_date IS NOT NULL
ORDER BY created_date DESC;
```

### 25. What are the logon sessions for a specific user?

```sql
SELECT 
    ls.artifact_obj_id,
    datetime(ls.start_time/1000, 'unixepoch') as start_time,
    datetime(ls.end_time/1000, 'unixepoch') as end_time,
    ls.logon_type,
    ls.direction,
    ls.status,
    ls.destination_ip,
    ls.source_ip,
    ls.destination_host_name,
    ls.source_host_name,
    ls.process,
    oa.login_name
FROM ct_logon_sessions ls
LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
WHERE oa.login_name = ?  -- Replace with username
ORDER BY ls.start_time DESC;
```

### 26. What are all successful logon sessions?

```sql
SELECT 
    ls.artifact_obj_id,
    datetime(ls.start_time/1000, 'unixepoch') as start_time,
    datetime(ls.end_time/1000, 'unixepoch') as end_time,
    ls.logon_type,
    ls.direction,
    ls.destination_ip,
    ls.source_ip,
    ls.destination_host_name,
    ls.source_host_name,
    oa.login_name
FROM ct_logon_sessions ls
LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
WHERE ls.status = 'Success'
ORDER BY ls.start_time DESC;
```

### 27. What are all failed logon attempts?

```sql
SELECT 
    ls.artifact_obj_id,
    datetime(ls.start_time/1000, 'unixepoch') as start_time,
    ls.logon_type,
    ls.direction,
    ls.status,
    ls.failure_reasons,
    ls.destination_ip,
    ls.source_ip,
    ls.destination_host_name,
    ls.source_host_name
FROM ct_logon_sessions ls
WHERE ls.status != 'Success' OR ls.failure_reasons IS NOT NULL
ORDER BY ls.start_time DESC;
```

### 28. What are incoming vs outgoing logon sessions?

```sql
SELECT 
    ls.direction,
    COUNT(*) as count,
    ls.logon_type,
    ls.status
FROM ct_logon_sessions ls
GROUP BY ls.direction, ls.logon_type, ls.status
ORDER BY count DESC;
```

### 29. What files are owned by a specific user account?

```sql
SELECT 
    f.obj_id,
    f.name,
    f.path,
    f.size,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    oa.login_name,
    oa.full_name
FROM tsk_files f
JOIN tsk_os_accounts oa ON f.os_account_obj_id = oa.os_account_obj_id
WHERE oa.login_name = ?  -- Replace with username
ORDER BY f.mtime DESC;
```

### 30. What are the account attributes for a specific user?

```sql
SELECT 
    oaa.os_account_obj_id,
    oa.login_name,
    oa.full_name,
    bat.type_name as attribute_type,
    oaa.value_text,
    oaa.value_int32,
    oaa.value_int64,
    datetime(oaa.value_int64/1000, 'unixepoch') as value_timestamp
FROM tsk_os_account_attributes oaa
JOIN tsk_os_accounts oa ON oaa.os_account_obj_id = oa.os_account_obj_id
JOIN blackboard_attribute_types bat ON oaa.attribute_type_id = bat.attribute_type_id
WHERE oa.login_name = ?  -- Replace with username
ORDER BY bat.type_name;
```

---

## Windows Event Logs

### 31. What Windows events occurred during a specific time period?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    we.record_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id,
    we.user_domain,
    we.user_sid,
    we.extractor,
    we.payload
FROM ct_windows_events we
WHERE we.timestamp BETWEEN ? AND ?  -- Replace with timestamps
ORDER BY we.timestamp DESC;
```

### 32. What are the most common Windows event IDs?

```sql
SELECT 
    event_id,
    COUNT(*) as count,
    log_name
FROM ct_windows_events
GROUP BY event_id, log_name
ORDER BY count DESC
LIMIT 50;
```

### 33. What Windows events are related to authentication failures?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id,
    we.user_domain,
    we.payload
FROM ct_windows_events we
WHERE we.event_id IN (4625, 4648, 4771, 4776)  -- Common auth failure events
   OR we.payload LIKE '%failure%'
   OR we.payload LIKE '%failed%'
ORDER BY we.timestamp DESC;
```

### 34. What Windows events involve a specific user?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id,
    we.user_domain,
    we.user_sid,
    we.payload
FROM ct_windows_events we
WHERE we.user_id = ?  -- Replace with username
   OR we.user_sid = ?  -- Or SID
ORDER BY we.timestamp DESC;
```

### 35. What events are from specific event logs (Security, System, Application)?

```sql
SELECT 
    we.log_name,
    COUNT(*) as count,
    MIN(datetime(we.timestamp/1000, 'unixepoch')) as earliest_event,
    MAX(datetime(we.timestamp/1000, 'unixepoch')) as latest_event
FROM ct_windows_events we
WHERE we.log_name LIKE '%Security%'
   OR we.log_name LIKE '%System%'
   OR we.log_name LIKE '%Application%'
GROUP BY we.log_name
ORDER BY count DESC;
```

### 36. What Windows events have specific keywords in their payload?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id,
    we.payload
FROM ct_windows_events we
WHERE we.payload LIKE '%malware%'
   OR we.payload LIKE '%virus%'
   OR we.payload LIKE '%suspicious%'
   OR we.payload LIKE '%unauthorized%'
ORDER BY we.timestamp DESC;
```

### 37. What are WinRM (Windows Remote Management) events?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.payload
FROM ct_windows_events we
WHERE we.log_name LIKE '%WinRM%'
ORDER BY we.timestamp DESC;
```

### 38. What events occurred around the time of a specific incident?

```sql
SELECT 
    we.artifact_obj_id,
    we.log_name,
    we.event_id,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id,
    we.payload
FROM ct_windows_events we
WHERE we.timestamp BETWEEN (? - 3600000) AND (? + 3600000)  -- 1 hour before/after
ORDER BY we.timestamp DESC;
```

---

## Network Activity

### 39. What network addresses (IPs and hostnames) are associated with hosts?

```sql
SELECT 
    ha.id,
    ha.address_type,
    ha.address,
    h.name as host_name,
    datetime(ham.time/1000, 'unixepoch') as time_active
FROM tsk_host_addresses ha
JOIN tsk_host_address_map ham ON ha.id = ham.addr_obj_id
JOIN tsk_hosts h ON ham.host_id = h.id
ORDER BY ham.time DESC;
```

### 40. What DNS names map to which IP addresses?

```sql
SELECT 
    dns.address as dns_name,
    ip.address as ip_address,
    datetime(dns_ip.time/1000, 'unixepoch') as mapping_time
FROM tsk_host_address_dns_ip_map dns_ip
JOIN tsk_host_addresses dns ON dns_ip.dns_address_id = dns.id
JOIN tsk_host_addresses ip ON dns_ip.ip_address_id = ip.id
ORDER BY dns_ip.time DESC;
```

### 41. What network addresses were used by specific objects/processes?

```sql
SELECT 
    ha.address,
    ha.address_type,
    o.type as object_type,
    datetime(hau.obj_id) as usage_time
FROM tsk_host_address_usage hau
JOIN tsk_host_addresses ha ON hau.addr_obj_id = ha.id
JOIN tsk_objects o ON hau.obj_id = o.obj_id
ORDER BY hau.obj_id DESC;
```

### 42. What are all unique IP addresses seen in the system?

```sql
SELECT DISTINCT
    ha.address,
    COUNT(*) as occurrence_count
FROM tsk_host_addresses ha
WHERE ha.address_type = 1  -- Assuming 1 = IP address
GROUP BY ha.address
ORDER BY occurrence_count DESC;
```

---

## Device Connections

### 43. What USB devices were connected to the system?

```sql
SELECT 
    di.artifact_obj_id,
    di.bus_type,
    di.vendor,
    di.product,
    di.vendor_id,
    di.product_id,
    di.serial_num,
    datetime(di.event_time/1000, 'unixepoch') as event_time,
    di.event_type,
    di.device_class,
    di.source
FROM ct_device_instances di
WHERE di.bus_type = 'USB'
ORDER BY di.event_time DESC;
```

### 44. What devices were connected during a specific time period?

```sql
SELECT 
    di.artifact_obj_id,
    di.bus_type,
    di.vendor,
    di.product,
    di.serial_num,
    datetime(di.event_time/1000, 'unixepoch') as event_time,
    di.event_type
FROM ct_device_instances di
WHERE di.event_time BETWEEN ? AND ?  -- Replace with timestamps
ORDER BY di.event_time DESC;
```

### 45. What devices have specific vendor IDs or product IDs?

```sql
SELECT 
    di.artifact_obj_id,
    di.vendor,
    di.product,
    di.vendor_id,
    di.product_id,
    di.serial_num,
    datetime(di.event_time/1000, 'unixepoch') as event_time,
    di.event_type
FROM ct_device_instances di
WHERE di.vendor_id = ?  -- Replace with vendor ID
   OR di.product_id = ?  -- Or product ID
ORDER BY di.event_time DESC;
```

### 46. What devices were connected but never disconnected?

```sql
SELECT 
    di1.artifact_obj_id,
    di1.vendor,
    di1.product,
    di1.serial_num,
    datetime(di1.event_time/1000, 'unixepoch') as connect_time,
    di1.event_type
FROM ct_device_instances di1
WHERE di1.event_type = 'Connect'
  AND NOT EXISTS (
    SELECT 1 FROM ct_device_instances di2
    WHERE di2.signature = di1.signature
      AND di2.event_type = 'Disconnect'
      AND di2.event_time > di1.event_time
  )
ORDER BY di1.event_time DESC;
```

### 47. What are the most frequently connected devices?

```sql
SELECT 
    di.vendor,
    di.product,
    di.serial_num,
    COUNT(*) as connection_count,
    MIN(datetime(di.event_time/1000, 'unixepoch')) as first_seen,
    MAX(datetime(di.event_time/1000, 'unixepoch')) as last_seen
FROM ct_device_instances di
WHERE di.event_type = 'Connect'
GROUP BY di.vendor, di.product, di.serial_num
ORDER BY connection_count DESC;
```

---

## Timeline Analysis

### 48. What is a chronological timeline of all file modifications?

```sql
SELECT 
    'File Modified' as event_type,
    f.name,
    f.path,
    datetime(f.mtime/1000, 'unixepoch') as event_time,
    f.size,
    f.md5
FROM tsk_files f
WHERE f.mtime IS NOT NULL AND f.mtime > 0
UNION ALL
SELECT 
    'Process Started' as event_type,
    pc.name,
    pc.path,
    datetime(pi.start_time/1000, 'unixepoch') as event_time,
    NULL as size,
    NULL as md5
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.start_time IS NOT NULL AND pi.start_time > 0
ORDER BY event_time DESC
LIMIT 1000;
```

### 49. What is a timeline of user logon sessions?

```sql
SELECT 
    'Logon' as event_type,
    oa.login_name,
    ls.destination_host_name,
    datetime(ls.start_time/1000, 'unixepoch') as event_time,
    ls.logon_type,
    ls.status
FROM ct_logon_sessions ls
LEFT JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
ORDER BY ls.start_time DESC;
```

### 50. What is a timeline combining processes, file modifications, and events?

```sql
SELECT 
    'Process' as event_type,
    pc.name as item_name,
    pc.path as item_path,
    datetime(pi.start_time/1000, 'unixepoch') as event_time,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.start_time IS NOT NULL
UNION ALL
SELECT 
    'File' as event_type,
    f.name,
    f.path,
    datetime(f.mtime/1000, 'unixepoch') as event_time,
    NULL as user_id
FROM tsk_files f
WHERE f.mtime IS NOT NULL AND f.mtime > 0
UNION ALL
SELECT 
    'Event' as event_type,
    CAST(we.event_id AS TEXT),
    we.log_name,
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id
FROM ct_windows_events we
WHERE we.timestamp IS NOT NULL
ORDER BY event_time DESC
LIMIT 5000;
```

### 51. What events occurred in the hour before a specific timestamp?

```sql
SELECT 
    'Process' as event_type,
    pc.name,
    datetime(pi.start_time/1000, 'unixepoch') as event_time,
    pi.user_id
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.start_time BETWEEN (? - 3600000) AND ?
UNION ALL
SELECT 
    'File Modified' as event_type,
    f.name,
    datetime(f.mtime/1000, 'unixepoch') as event_time,
    NULL
FROM tsk_files f
WHERE f.mtime BETWEEN (? - 3600000) AND ?
UNION ALL
SELECT 
    'Windows Event' as event_type,
    CAST(we.event_id AS TEXT),
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    we.user_id
FROM ct_windows_events we
WHERE we.timestamp BETWEEN (? - 3600000) AND ?
ORDER BY event_time DESC;
```

---

## Security Analysis

### 52. What files are unsigned or have verification failures?

```sql
SELECT 
    ar.artifact_obj_id,
    ar.conclusion,
    ar.justification,
    ar.significance,
    ar.priority,
    f.name,
    f.path,
    f.md5,
    f.sha256
FROM tsk_analysis_results ar
JOIN blackboard_artifacts ba ON ar.artifact_obj_id = ba.artifact_obj_id
JOIN tsk_objects o ON ba.obj_id = o.obj_id
JOIN tsk_files f ON o.obj_id = f.obj_id
WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'CouldNotVerify', 'Verification Failure')
ORDER BY ar.priority DESC, ar.significance DESC;
```

### 53. What artifacts have high significance or priority scores?

```sql
SELECT 
    ar.artifact_obj_id,
    ar.conclusion,
    ar.significance,
    ar.priority,
    ar.justification,
    bat.display_name as artifact_type
FROM tsk_analysis_results ar
JOIN blackboard_artifacts ba ON ar.artifact_obj_id = ba.artifact_obj_id
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
WHERE ar.significance > 50 OR ar.priority > 50
ORDER BY ar.priority DESC, ar.significance DESC;
```

### 54. What files are marked as "Interesting" or suspicious?

```sql
SELECT 
    ba.artifact_id,
    bat.display_name as artifact_type,
    f.name,
    f.path,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    ar.conclusion,
    ar.significance,
    ar.priority
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN tsk_objects o ON ba.obj_id = o.obj_id
JOIN tsk_files f ON o.obj_id = f.obj_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE bat.type_name LIKE '%INTERESTING%'
   OR bat.type_name LIKE '%SUSPICIOUS%'
ORDER BY ar.priority DESC NULLS LAST;
```

### 55. What processes are associated with high-priority artifacts?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    ar.significance,
    ar.priority,
    ar.conclusion
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
WHERE ar.priority > 30 OR ar.significance > 30
ORDER BY ar.priority DESC;
```

### 56. What are hashset hits (known malicious files)?

```sql
SELECT 
    ba.artifact_id,
    f.name,
    f.path,
    f.md5,
    f.sha256,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    ar.conclusion,
    ar.justification
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN tsk_objects o ON ba.obj_id = o.obj_id
JOIN tsk_files f ON o.obj_id = f.obj_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE bat.type_name = 'TSK_HASHSET_HIT'
ORDER BY f.mtime DESC;
```

### 57. What files have extension mismatches (potential obfuscation)?

```sql
SELECT 
    ba.artifact_id,
    f.name,
    f.path,
    f.extension,
    f.mime_type,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    ar.conclusion
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN tsk_objects o ON ba.obj_id = o.obj_id
JOIN tsk_files f ON o.obj_id = f.obj_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE bat.type_name = 'TSK_EXT_MISMATCH_DETECTED'
ORDER BY f.mtime DESC;
```

### 58. What encryption was detected on the system?

```sql
SELECT 
    ba.artifact_id,
    bat.display_name as artifact_type,
    f.name,
    f.path,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    ar.conclusion,
    ar.justification
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN tsk_objects o ON ba.obj_id = o.obj_id
JOIN tsk_files f ON o.obj_id = f.obj_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE bat.type_name IN ('TSK_ENCRYPTION_DETECTED', 'TSK_ENCRYPTION_SUSPECTED')
ORDER BY f.mtime DESC;
```

---

## Artifact Analysis

### 59. What are all artifacts of a specific type?

```sql
SELECT 
    ba.artifact_id,
    bat.display_name as artifact_type,
    ba.obj_id,
    datetime(ba.artifact_obj_id) as artifact_time
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
WHERE bat.type_name = ?  -- Replace with artifact type
ORDER BY ba.artifact_id DESC;
```

### 60. What attributes are associated with a specific artifact?

```sql
SELECT 
    ba.artifact_id,
    bat.type_name as artifact_type,
    att.type_name as attribute_type,
    att.display_name as attribute_display_name,
    ba_attr.value_text,
    ba_attr.value_int32,
    ba_attr.value_int64,
    ba_attr.source,
    ba_attr.context
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE ba.artifact_id = ?  -- Replace with artifact ID
ORDER BY att.type_name;
```

### 61. What are the most common artifact types found?

```sql
SELECT 
    bat.type_name,
    bat.display_name,
    COUNT(*) as count
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
GROUP BY bat.type_name, bat.display_name
ORDER BY count DESC;
```

### 62. What artifacts have been reviewed vs unreviewed?

```sql
SELECT 
    rs.review_status_name,
    rs.display_name,
    COUNT(*) as count
FROM blackboard_artifacts ba
JOIN review_statuses rs ON ba.review_status_id = rs.review_status_id
GROUP BY rs.review_status_name, rs.display_name
ORDER BY count DESC;
```

### 63. What artifacts are linked to specific OS accounts?

```sql
SELECT 
    tda.artifact_obj_id,
    oa.login_name,
    oa.full_name,
    bat.display_name as artifact_type,
    ar.conclusion,
    ar.significance,
    ar.priority
FROM tsk_data_artifacts tda
JOIN tsk_os_accounts oa ON tda.os_account_obj_id = oa.os_account_obj_id
JOIN blackboard_artifacts ba ON tda.artifact_obj_id = ba.artifact_obj_id
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE oa.login_name = ?  -- Replace with username
ORDER BY ar.priority DESC NULLS LAST;
```

---

## Web Activity

### 64. What web bookmarks were found?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as url,
    ba_attr.context as bookmark_name
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE bat.type_name = 'TSK_WEB_BOOKMARK'
  AND att.type_name LIKE '%URL%'
ORDER BY ba.artifact_id DESC;
```

### 65. What web history entries exist?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as url,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as visit_time,
    ba_attr.context
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE bat.type_name = 'TSK_WEB_HISTORY'
ORDER BY ba_attr.value_int64 DESC;
```

### 66. What web downloads occurred?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as download_url,
    ba_attr.context as file_path,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as download_time
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE bat.type_name = 'TSK_WEB_DOWNLOAD'
ORDER BY ba_attr.value_int64 DESC;
```

### 67. What web search queries were made?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as search_query,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as search_time,
    ba_attr.context as search_engine
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE bat.type_name = 'TSK_WEB_SEARCH_QUERY'
ORDER BY ba_attr.value_int64 DESC;
```

### 68. What web cookies were found?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as cookie_name,
    ba_attr.context as cookie_value,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as cookie_time
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
JOIN blackboard_attribute_types att ON ba_attr.attribute_type_id = att.attribute_type_id
WHERE bat.type_name = 'TSK_WEB_COOKIE'
ORDER BY ba_attr.value_int64 DESC;
```

---

## Data Access Patterns

### 69. What files were accessed from removable drives or network shares?

```sql
SELECT 
    uad.artifact_obj_id,
    uad.user_id,
    uad.path,
    uad.raw_path_data,
    datetime(uad.access_date/1000, 'unixepoch') as access_date
FROM ct_user_accessed_data uad
WHERE uad.path LIKE 'E:%'
   OR uad.path LIKE 'F:%'
   OR uad.path LIKE '\\%'
   OR uad.raw_path_data LIKE '%USB%'
ORDER BY uad.access_date DESC;
```

### 70. What are the most frequently accessed files?

```sql
SELECT 
    uad.path,
    COUNT(*) as access_count,
    MIN(datetime(uad.access_date/1000, 'unixepoch')) as first_access,
    MAX(datetime(uad.max_last_access_date/1000, 'unixepoch')) as last_access,
    GROUP_CONCAT(DISTINCT uad.user_id) as users
FROM ct_user_accessed_data uad
GROUP BY uad.path
ORDER BY access_count DESC
LIMIT 100;
```

### 71. What files were accessed by multiple users?

```sql
SELECT 
    uad.path,
    COUNT(DISTINCT uad.user_id) as user_count,
    GROUP_CONCAT(DISTINCT uad.user_id) as users,
    MAX(datetime(uad.max_last_access_date/1000, 'unixepoch')) as last_access
FROM ct_user_accessed_data uad
GROUP BY uad.path
HAVING user_count > 1
ORDER BY user_count DESC;
```

---

## Malware & Suspicious Activity

### 72. What processes were executed from unusual locations?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.user_id,
    ar.conclusion,
    ar.significance,
    ar.priority
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
LEFT JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
WHERE pc.path NOT LIKE '%/Windows/%'
  AND pc.path NOT LIKE '%/Program Files/%'
  AND pc.path NOT LIKE '%/Program Files (x86)/%'
ORDER BY ar.priority DESC NULLS LAST, pi.start_time DESC;
```

### 73. What files have been recently created and executed?

```sql
SELECT 
    f.obj_id,
    f.name,
    f.path,
    datetime(f.ctime/1000, 'unixepoch') as created_time,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    f.md5,
    f.sha256,
    pc.name as process_name,
    datetime(pi.start_time/1000, 'unixepoch') as execution_time
FROM tsk_files f
JOIN ct_process_config pc ON f.obj_id = pc.file_obj_id
JOIN ct_process_instances pi ON pc.artifact_obj_id = pi.process_config_obj_id
WHERE f.extension = '.exe'
  AND f.ctime > (SELECT MAX(added_date_time) FROM data_source_info) - 604800000  -- Last 7 days
ORDER BY f.ctime DESC;
```

### 74. What processes have suspicious command-line arguments?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name,
    pc.path,
    pc.arguments,
    datetime(pi.start_time/1000, 'unixepoch') as start_time,
    pi.user_id,
    pi.elevated_admin_priv,
    ar.conclusion
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
LEFT JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
WHERE pc.arguments LIKE '%/noprofile%'
   OR pc.arguments LIKE '%-nop%'
   OR pc.arguments LIKE '%hidden%'
   OR pc.arguments LIKE '%-w hidden%'
   OR pc.arguments LIKE '%bypass%'
   OR pc.arguments LIKE '%-enc%'
ORDER BY pi.start_time DESC;
```

### 75. What files are both unsigned and recently modified?

```sql
SELECT 
    f.obj_id,
    f.name,
    f.path,
    datetime(f.mtime/1000, 'unixepoch') as modified_time,
    f.md5,
    f.sha256,
    ar.conclusion,
    ar.justification
FROM tsk_files f
JOIN blackboard_artifacts ba ON f.obj_id = ba.obj_id
JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'CouldNotVerify')
  AND f.mtime > (SELECT MAX(added_date_time) FROM data_source_info) - 2592000000  -- Last 30 days
ORDER BY f.mtime DESC;
```

---

## System Configuration

### 76. What programs are installed on the system?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as program_name,
    ba_attr.context as install_path,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as install_date
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
WHERE bat.type_name = 'TSK_INSTALLED_PROG'
ORDER BY ba_attr.value_int64 DESC;
```

### 77. What are the run programs (startup items)?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as program_path,
    ba_attr.context as registry_key,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as added_date
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
WHERE bat.type_name = 'TSK_PROG_RUN'
ORDER BY ba_attr.value_int64 DESC;
```

### 78. What is the operating system information?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.type_name as attribute_type,
    ba_attr.value_text as value
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
WHERE bat.type_name = 'TSK_OS_INFO'
ORDER BY ba_attr.type_name;
```

### 79. What are recent documents accessed?

```sql
SELECT 
    ba.artifact_id,
    ba_attr.value_text as document_path,
    datetime(ba_attr.value_int64/1000, 'unixepoch') as access_time
FROM blackboard_artifacts ba
JOIN blackboard_artifact_types bat ON ba.artifact_type_id = bat.artifact_type_id
JOIN blackboard_attributes ba_attr ON ba.artifact_id = ba_attr.artifact_id
WHERE bat.type_name = 'TSK_RECENT_OBJ'
ORDER BY ba_attr.value_int64 DESC;
```

---

## Account Relationships

### 80. What account relationships exist?

```sql
SELECT 
    ar.relationship_id,
    a1.account_unique_identifier as account1,
    at1.display_name as account1_type,
    a2.account_unique_identifier as account2,
    at2.display_name as account2_type,
    ar.relationship_type,
    datetime(ar.date_time/1000, 'unixepoch') as relationship_date
FROM account_relationships ar
JOIN accounts a1 ON ar.account1_id = a1.account_id
JOIN account_types at1 ON a1.account_type_id = at1.account_type_id
JOIN accounts a2 ON ar.account2_id = a2.account_id
JOIN account_types at2 ON a2.account_type_id = at2.account_type_id
ORDER BY ar.date_time DESC;
```

### 81. What accounts are linked to specific account types?

```sql
SELECT 
    a.account_id,
    a.account_unique_identifier,
    at.display_name as account_type
FROM accounts a
JOIN account_types at ON a.account_type_id = at.account_type_id
WHERE at.type_name = ?  -- Replace with account type (EMAIL, PHONE, etc.)
ORDER BY a.account_id;
```

---

## File Integrity & Hashes

### 82. What files have specific MD5 hashes?

```sql
SELECT 
    obj_id,
    name,
    path,
    md5,
    sha256,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time
FROM tsk_files
WHERE md5 = ?  -- Replace with MD5 hash
   OR md5 IN (?, ?, ?);  -- Or multiple hashes
```

### 83. What files have specific SHA256 hashes?

```sql
SELECT 
    obj_id,
    name,
    path,
    md5,
    sha256,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time
FROM tsk_files
WHERE sha256 = ?  -- Replace with SHA256 hash
   OR sha256 IN (?, ?, ?);  -- Or multiple hashes
```

### 84. What files have duplicate hashes (potential duplicates or copies)?

```sql
SELECT 
    md5,
    sha256,
    COUNT(*) as file_count,
    GROUP_CONCAT(path, ' | ') as file_paths
FROM tsk_files
WHERE md5 IS NOT NULL AND md5 != ''
GROUP BY md5, sha256
HAVING file_count > 1
ORDER BY file_count DESC;
```

### 85. What files are missing hash values?

```sql
SELECT 
    obj_id,
    name,
    path,
    size,
    datetime(mtime/1000, 'unixepoch') as modified_time
FROM tsk_files
WHERE (md5 IS NULL OR md5 = '')
  AND (sha256 IS NULL OR sha256 = '')
ORDER BY mtime DESC;
```

### 86. What files have been verified against signature databases?

```sql
SELECT 
    f.obj_id,
    f.name,
    f.path,
    f.md5,
    f.sha256,
    cfe.signature_status,
    ar.conclusion,
    ar.justification
FROM tsk_files f
JOIN ct_file_ext cfe ON f.obj_id = cfe.obj_id
LEFT JOIN blackboard_artifacts ba ON f.obj_id = ba.obj_id
LEFT JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE cfe.signature_status IS NOT NULL
ORDER BY f.mtime DESC;
```

---

## Advanced Correlation Queries

### 87. What processes executed files that are marked as suspicious?

```sql
SELECT 
    pi.artifact_obj_id,
    pc.name as process_name,
    pc.path as process_path,
    f.name as file_name,
    f.path as file_path,
    datetime(pi.start_time/1000, 'unixepoch') as execution_time,
    ar.conclusion,
    ar.significance,
    ar.priority
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
JOIN tsk_files f ON pc.file_obj_id = f.obj_id
JOIN blackboard_artifacts ba ON f.obj_id = ba.obj_id
JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'Suspicious')
ORDER BY ar.priority DESC, pi.start_time DESC;
```

### 88. What users accessed files that are marked as high priority?

```sql
SELECT 
    uad.user_id,
    uad.user_domain,
    uad.path,
    datetime(uad.access_date/1000, 'unixepoch') as access_date,
    ar.conclusion,
    ar.significance,
    ar.priority
FROM ct_user_accessed_data uad
JOIN blackboard_artifacts ba ON uad.artifact_obj_id = ba.artifact_obj_id
JOIN tsk_analysis_results ar ON ba.artifact_obj_id = ar.artifact_obj_id
WHERE ar.priority > 50 OR ar.significance > 50
ORDER BY ar.priority DESC, uad.access_date DESC;
```

### 89. What events occurred around the time suspicious processes were executed?

```sql
SELECT 
    'Process' as source,
    pc.name,
    datetime(pi.start_time/1000, 'unixepoch') as event_time,
    ar.conclusion
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'Suspicious')
UNION ALL
SELECT 
    'Event' as source,
    CAST(we.event_id AS TEXT),
    datetime(we.timestamp/1000, 'unixepoch') as event_time,
    NULL
FROM ct_windows_events we
WHERE we.timestamp BETWEEN (
    SELECT MIN(pi.start_time) - 3600000 
    FROM ct_process_instances pi
    JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
    WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'Suspicious')
) AND (
    SELECT MAX(pi.start_time) + 3600000 
    FROM ct_process_instances pi
    JOIN tsk_analysis_results ar ON pi.artifact_obj_id = ar.artifact_obj_id
    WHERE ar.conclusion IN ('Unsigned', 'Untrusted', 'Suspicious')
)
ORDER BY event_time DESC;
```

### 90. What is a complete activity profile for a specific user?

```sql
SELECT 
    'Logon' as activity_type,
    datetime(ls.start_time/1000, 'unixepoch') as activity_time,
    ls.logon_type as details,
    NULL as item_name
FROM ct_logon_sessions ls
JOIN tsk_os_accounts oa ON ls.destination_os_account_obj_id = oa.os_account_obj_id
WHERE oa.login_name = ?  -- Replace with username
UNION ALL
SELECT 
    'File Access' as activity_type,
    datetime(uad.access_date/1000, 'unixepoch') as activity_time,
    uad.path as details,
    NULL as item_name
FROM ct_user_accessed_data uad
WHERE uad.user_id = ?
UNION ALL
SELECT 
    'Process' as activity_type,
    datetime(pi.start_time/1000, 'unixepoch') as activity_time,
    pc.path as details,
    pc.name as item_name
FROM ct_process_instances pi
JOIN ct_process_config pc ON pi.process_config_obj_id = pc.artifact_obj_id
WHERE pi.user_id = ?
ORDER BY activity_time DESC;
```

---

## Data Collection & Errors

### 91. What errors occurred during data collection?

```sql
SELECT 
    id,
    title,
    description,
    datetime(time_stamp/1000, 'unixepoch') as error_time,
    severity,
    data_source_id
FROM ct_errors
ORDER BY time_stamp DESC;
```

### 92. What data sources were collected?

```sql
SELECT 
    obj_id,
    device_id,
    time_zone,
    datetime(added_date_time/1000, 'unixepoch') as collection_time,
    acquisition_tool_name,
    acquisition_tool_version,
    host_id
FROM data_source_info
ORDER BY added_date_time DESC;
```

### 93. What files were collected vs not collected?

```sql
SELECT 
    fcts.name as collection_status,
    COUNT(*) as file_count
FROM tsk_files f
JOIN file_collection_status_types fcts ON f.collected = fcts.collection_status_type
GROUP BY fcts.name
ORDER BY file_count DESC;
```

---

## Summary Statistics

### 94. What are the overall statistics for the investigation?

```sql
SELECT 
    'Total Files' as metric,
    COUNT(*) as count
FROM tsk_files
UNION ALL
SELECT 
    'Total Processes',
    COUNT(*)
FROM ct_process_instances
UNION ALL
SELECT 
    'Total Windows Events',
    COUNT(*)
FROM ct_windows_events
UNION ALL
SELECT 
    'Total Artifacts',
    COUNT(*)
FROM blackboard_artifacts
UNION ALL
SELECT 
    'Total Users',
    COUNT(*)
FROM tsk_os_accounts
UNION ALL
SELECT 
    'Total Devices',
    COUNT(*)
FROM ct_device_instances
UNION ALL
SELECT 
    'High Priority Artifacts',
    COUNT(*)
FROM tsk_analysis_results
WHERE priority > 50 OR significance > 50;
```

### 95. What is the distribution of file types?

```sql
SELECT 
    extension,
    COUNT(*) as count,
    SUM(size) as total_size
FROM tsk_files
WHERE extension IS NOT NULL AND extension != ''
GROUP BY extension
ORDER BY count DESC
LIMIT 50;
```

### 96. What is the distribution of process execution times?

```sql
SELECT 
    CASE 
        WHEN (end_time - start_time) < 1000 THEN '< 1 second'
        WHEN (end_time - start_time) < 60000 THEN '1-60 seconds'
        WHEN (end_time - start_time) < 3600000 THEN '1-60 minutes'
        ELSE '> 1 hour'
    END as duration_category,
    COUNT(*) as process_count
FROM ct_process_instances
WHERE end_time IS NOT NULL AND end_time > start_time
GROUP BY duration_category;
```

---

## Notes on Using These Queries

1. **Timestamp Format**: Most timestamps are in Unix epoch milliseconds. Use `datetime(timestamp/1000, 'unixepoch')` to convert to readable format.

2. **Parameter Substitution**: Replace `?` placeholders with actual values when executing queries.

3. **Performance**: For large datasets, consider adding `LIMIT` clauses or date range filters.

4. **Joins**: Many queries join multiple tables. Ensure you understand the relationships between tables.

5. **NULL Handling**: Some fields may be NULL. Use `IS NULL` or `IS NOT NULL` checks as needed.

6. **Case Sensitivity**: SQLite string comparisons are case-sensitive by default. Use `LIKE` with appropriate case handling.

---

## Total Questions: 96

This comprehensive list covers:
- File system forensics
- Process analysis
- User activity tracking
- Network forensics
- Device analysis
- Timeline reconstruction
- Security analysis
- Artifact correlation
- Web activity
- And much more!

Each question includes a ready-to-use SQL query that can be executed against the `incident_data.ind` database.

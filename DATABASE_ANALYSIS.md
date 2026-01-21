# Cyber Triage Incident Database Analysis

## Database Overview
- **Database File**: `incident_data.ind`
- **Database Type**: SQLite 3.x
- **Schema Version**: 4.11.0
- **Total Objects**: 505,706
- **Data Sources**: 2 (hosts: "local_1 Host" and "DESKTOP-BCF7VQ4")
- **Tool**: Cyber Triage v3.15.0

---

## Table Categories and Structure

### 1. Core Infrastructure Tables (The Sleuth Kit - TSK)

#### `tsk_objects` (505,706 rows)
- **Purpose**: Central object registry - every artifact, file, account, etc. has an entry here
- **Key Fields**: 
  - `obj_id` (PRIMARY KEY): Unique identifier for all objects
  - `par_obj_id`: Parent object reference (for hierarchical relationships)
  - `type`: Object type identifier
- **Role**: Foundation table linking all other tables together

#### `tsk_db_info` (1 row)
- **Purpose**: Database metadata
- **Fields**: `schema_ver`, `tsk_ver`, `schema_minor_ver`

#### `tsk_db_info_extended` (5 rows)
- **Purpose**: Extended database information
- **Fields**: `name`, `value` (key-value pairs)

---

### 2. Host and Network Information

#### `tsk_hosts` (2 rows)
- **Purpose**: Stores information about analyzed hosts/systems
- **Key Fields**:
  - `id`: Host identifier
  - `name`: Hostname (e.g., "DESKTOP-BCF7VQ4")
  - `person_id`: Links to person if applicable
  - `db_status`: Status flag
- **Sample Data**: "local_1 Host", "DESKTOP-BCF7VQ4"

#### `tsk_host_addresses` (287 rows)
- **Purpose**: Network addresses (IP addresses, DNS names)
- **Key Fields**:
  - `id`: Address identifier
  - `address_type`: Type of address
  - `address`: The actual address (IP or DNS name)

#### `tsk_host_address_map` (7 rows)
- **Purpose**: Maps hosts to their network addresses
- **Key Fields**: `host_id`, `addr_obj_id`, `time` (when address was active)

#### `tsk_host_address_dns_ip_map` (6 rows)
- **Purpose**: Maps DNS names to IP addresses
- **Key Fields**: `dns_address_id`, `ip_address_id`, `time`

#### `tsk_host_address_usage` (281 rows)
- **Purpose**: Tracks where network addresses are used
- **Key Fields**: `addr_obj_id`, `obj_id` (what used the address), `data_source_obj_id`

---

### 3. Data Source Information

#### `data_source_info` (2 rows)
- **Purpose**: Information about where data was collected from
- **Key Fields**:
  - `obj_id`: Links to tsk_objects
  - `device_id`: Device identifier
  - `time_zone`: Timezone information
  - `acquisition_details`: JSON with detailed collection info
  - `acquisition_tool_name`: "Cyber Triage"
  - `acquisition_tool_version`: "3.15.0"
  - `host_id`: Links to tsk_hosts
  - `added_date_time`: Timestamp when data was added
- **Sample Data**: Contains detailed JSON with collection parameters, counters, and metadata

---

### 4. File System Information

#### `tsk_fs_info` (1 row)
- **Purpose**: File system metadata
- **Key Fields**: 
  - `obj_id`: Links to tsk_objects
  - `data_source_obj_id`: Which data source
  - `fs_type`: File system type
  - `block_size`, `block_count`: File system dimensions
  - `root_inum`, `first_inum`, `last_inum`: Inode ranges

#### `tsk_files` (484,964 rows) ⭐ **LARGEST TABLE**
- **Purpose**: File system entries - every file and directory
- **Key Fields**:
  - `obj_id`: Links to tsk_objects
  - `name`: File/directory name
  - `path`: File path
  - `size`: File size
  - `ctime`, `crtime`, `atime`, `mtime`: Timestamps (created, created time, accessed, modified)
  - `md5`, `sha1`, `sha256`: Hash values
  - `mime_type`: MIME type
  - `extension`: File extension
  - `os_account_obj_id`: Owner account
  - `collected`: Collection status
- **Note**: This is the largest table with nearly 485K file entries

#### `tsk_file_layout` (0 rows)
- **Purpose**: Physical layout of files on disk
- **Key Fields**: `obj_id`, `byte_start`, `byte_len`, `sequence`

#### `tsk_file_attributes` (481,657 rows)
- **Purpose**: Extended attributes/metadata for files
- **Key Fields**: 
  - `obj_id`: Links to tsk_files
  - `attribute_type_id`: Type of attribute
  - `value_type`: Data type (byte, text, int32, int64, double)
  - `value_*`: Various value fields depending on type

#### `tsk_files_path` (0 rows)
- **Purpose**: Alternative path representations
- **Key Fields**: `obj_id`, `path`, `encoding_type`

#### `tsk_files_derived` (0 rows)
- **Purpose**: Derived/extracted files
- **Key Fields**: `obj_id`, `derived_id`, `rederive`

#### `ct_file_ext` (484,963 rows)
- **Purpose**: Cyber Triage extended file information
- **Key Fields**:
  - `obj_id`: Links to tsk_files
  - `path_md5`: MD5 hash of file path
  - `signature_status`: Digital signature verification status

---

### 5. Operating System Accounts

#### `tsk_os_account_realms` (8 rows)
- **Purpose**: Account realms/domains
- **Key Fields**:
  - `id`: Realm identifier
  - `realm_name`: Realm name
  - `realm_addr`: Realm address
  - `realm_signature`: Unique signature

#### `tsk_os_accounts` (17 rows)
- **Purpose**: Operating system user accounts
- **Key Fields**:
  - `os_account_obj_id`: Links to tsk_objects
  - `login_name`: Username (e.g., "foren", "administrator", "SYSTEM")
  - `full_name`: Full display name
  - `realm_id`: Links to realm
  - `addr`: Account SID (e.g., "S-1-5-21-3994919771-3543288242-1251980332-1001")
  - `signature`: Unique account signature
  - `type`: Account type
  - `created_date`: When account was created
- **Sample Data**: Includes accounts like "foren", "administrator", "SYSTEM", and service accounts

#### `tsk_os_account_instances` (19 rows)
- **Purpose**: Account instances per data source
- **Key Fields**: `os_account_obj_id`, `data_source_obj_id`, `instance_type`

#### `tsk_os_account_attributes` (68 rows)
- **Purpose**: Extended attributes for OS accounts
- **Key Fields**: `os_account_obj_id`, `host_id`, `attribute_type_id`, various value fields

---

### 6. Process Information (Cyber Triage)

#### `ct_process_config` (811 rows)
- **Purpose**: Process configurations - unique processes by path/name
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `name`: Process name (e.g., "calc.exe", "cmd.exe", "notepad.exe")
  - `path`: Full path (e.g., "/windows/system32/calc.exe")
  - `path_normalized`: Normalized path
  - `arguments`: Command line arguments
  - `earliest_time`, `latest_time`: Time range when process ran
  - `earliest_instanceid`, `latest_instanceid`: Instance identifiers
  - `os_account_obj_id`: Account that ran the process
  - `file_obj_id`: Links to executable file

#### `ct_process_instances` (2,569 rows)
- **Purpose**: Individual process execution instances
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `process_config_obj_id`: Links to ct_process_config
  - `parent_obj_id`: Parent process
  - `display_name`: Process display name
  - `raw_path_data`: Raw path information
  - `observation_type`: How process was observed (e.g., "LocalTrace")
  - `start_time`, `end_time`: Process execution times
  - `pid`, `ppid`: Process IDs
  - `parent_path`: Parent process path
  - `user_id`, `user_domain`, `user_sid`: User information
  - `elevated_admin_priv`: Admin privileges flag
  - `extractor`: Tool that extracted this (e.g., "CollectionTool")
- **Sample Data**: Shows processes like calc.exe, cmd.exe, notepad.exe with timestamps and user info

#### `ct_process_dlls` (11,239 rows)
- **Purpose**: DLLs loaded by processes
- **Key Fields**:
  - `process_instance_obj_id`: Links to process instance artifact
  - `path`: DLL path
  - `path_md5`: MD5 hash of path

---

### 7. Windows Event Logs

#### `ct_windows_events` (8,573 rows)
- **Purpose**: Windows Event Log entries
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `user_id`, `user_domain`, `user_sid`: User information
  - `log_name`: Event log name (e.g., "Microsoft-Windows-WinRM/Operational")
  - `log_path`: Path to event log file
  - `event_id`: Windows event ID
  - `record_id`: Event record ID
  - `timestamp`: Event timestamp
  - `payload`: JSON payload with event details
  - `extractor`: Tool that extracted this (e.g., "SystemAPI")
- **Sample Data**: Includes WinRM operational events with authentication failure messages

#### `ct_log_lines` (0 rows)
- **Purpose**: Generic log file entries
- **Key Fields**: Similar to ct_windows_events but for non-Windows logs

---

### 8. User Activity and Data Access

#### `ct_user_accessed_data` (484 rows)
- **Purpose**: Files and data accessed by users
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `user_id`, `user_domain`, `user_sid`: User information
  - `path`: Path to accessed file/data
  - `raw_path_data`: Raw path representation
  - `access_date`, `max_last_access_date`: Access timestamps
- **Sample Data**: Shows user "foren" accessing files like KeePass database, screen capture files, etc.

---

### 9. Authentication and Logon Sessions

#### `ct_logon_sessions` (11 rows)
- **Purpose**: User logon sessions
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `start_time`, `end_time`: Session duration
  - `logon_type`: Type of logon (e.g., "LT_LOCAL_INTERACTIVE")
  - `direction`: "INCOMING" or "OUTGOING"
  - `status`: "Success" or failure
  - `destination_os_account_obj_id`, `source_os_account_obj_id`: Account references
  - `destination_ip`, `source_ip`: IP addresses
  - `destination_host_name`, `source_host_name`: Hostnames
  - `process`: Process that initiated logon
  - `service_name`: Service name if applicable
- **Sample Data**: Shows local interactive logons from 127.0.0.1 to desktop-bcf7vq4

---

### 10. Device Information

#### `ct_device_instances` (159 rows)
- **Purpose**: USB and other device connections
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `bus_type`: Bus type (e.g., "USB")
  - `signature`: Device signature
  - `event_type`: "Connect" or "Disconnect"
  - `event_time`: When device was connected/disconnected
  - `vendor`, `product`: Device vendor and product names
  - `vendor_id`, `product_id`: Vendor/product IDs
  - `serial_num`: Serial number
  - `device_class`: Device class
  - `source`: Source of information
- **Sample Data**: Shows USB devices like Logitech mouse and SanDisk USB drives

---

### 11. Artifacts and Analysis (Blackboard System)

#### `blackboard_artifact_types` (298 rows)
- **Purpose**: Types of artifacts that can be stored
- **Key Fields**:
  - `artifact_type_id`: Type identifier
  - `type_name`: Internal name (e.g., "TSK_GEN_INFO", "TSK_WEB_BOOKMARK")
  - `display_name`: Human-readable name (e.g., "General Info", "Web Bookmarks")
  - `category_type`: Category classification
- **Sample Types**: Web Bookmarks, Web Cookies, Web History, Installed Programs, Hashset Hits, USB Devices, Email Messages, OS Accounts, etc.

#### `blackboard_artifacts` (20,435 rows)
- **Purpose**: Central artifact storage - all discovered artifacts
- **Key Fields**:
  - `artifact_id`: Unique artifact identifier
  - `obj_id`: Links to tsk_objects (the artifact itself)
  - `artifact_obj_id`: Alternative object reference
  - `data_source_obj_id`: Which data source this came from
  - `artifact_type_id`: Type of artifact
  - `review_status_id`: Review status

#### `blackboard_attribute_types` (287 rows)
- **Purpose**: Types of attributes that can be attached to artifacts
- **Key Fields**:
  - `attribute_type_id`: Attribute type identifier
  - `type_name`: Internal name
  - `display_name`: Human-readable name
  - `value_type`: Data type (byte, text, int32, int64, double)

#### `blackboard_attributes` (25,284 rows)
- **Purpose**: Attributes/metadata attached to artifacts
- **Key Fields**:
  - `artifact_id`: Links to blackboard_artifacts
  - `artifact_type_id`: Artifact type
  - `source`, `context`: Source and context information
  - `attribute_type_id`: Type of attribute
  - `value_type`: Data type
  - `value_byte`, `value_text`, `value_int32`, `value_int64`, `value_double`: Value fields

#### `tsk_analysis_results` (4,660 rows)
- **Purpose**: Analysis conclusions and scoring for artifacts
- **Key Fields**:
  - `artifact_obj_id`: Links to artifact
  - `conclusion`: Analysis conclusion (e.g., "Trusted/MS", "Trusted")
  - `significance`: Significance score
  - `priority`: Priority score
  - `configuration`: Configuration used
  - `justification`: Why this conclusion was reached (e.g., "Signed by Microsoft Corporation")
  - `ignore_score`: Whether to ignore in scoring
- **Sample Data**: Shows trusted files signed by Microsoft, Mozilla, Adobe, etc.

#### `tsk_aggregate_score` (753 rows)
- **Purpose**: Aggregate scoring for objects
- **Key Fields**:
  - `obj_id`: Links to tsk_objects
  - `data_source_obj_id`: Data source
  - `significance`: Significance score
  - `priority`: Priority score

#### `tsk_data_artifacts` (4,015 rows)
- **Purpose**: Links artifacts to OS accounts
- **Key Fields**: `artifact_obj_id`, `os_account_obj_id`

---

### 12. Source Information

#### `ct_source_info` (19,260 rows)
- **Purpose**: Information about where artifacts were found
- **Key Fields**:
  - `artifact_obj_id`: Links to blackboard_artifacts
  - `data_source_obj_id`: Data source
  - `source_type`: Type of source
  - `source_sub_type`: Sub-type
  - `source_path`: Path to source
  - `source_key_name`, `source_value_name`: Registry key/value names
  - `source_event_log_name`, `source_event_record_id`, `source_event_event_id`: Event log references
  - `source_wmi_namespace`: WMI namespace
  - `source_last_write_timestamp`: When source was last written
  - `source_obj_id`: Links to another artifact
  - `source_payload`: Additional payload data

#### `ct_source_file_info` (1,787 rows)
- **Purpose**: Information about source files
- **Key Fields**:
  - `was_found`: Whether file was found
  - `obj_id`: Links to tsk_files
  - `description`: Description
  - `path`: File path
  - `file_size`: File size
  - `data_source_obj_id`: Data source

---

### 13. Accounts and Relationships

#### `account_types` (20 rows)
- **Purpose**: Types of accounts that can be tracked
- **Key Fields**: `account_type_id`, `type_name`, `display_name`
- **Types**: Credit Card, Device, Phone, Email, Facebook, Twitter, Instagram, WhatsApp, Messaging Apps, Websites, etc.

#### `accounts` (0 rows)
- **Purpose**: Account instances
- **Key Fields**: `account_id`, `account_type_id`, `account_unique_identifier`

#### `account_relationships` (0 rows)
- **Purpose**: Relationships between accounts
- **Key Fields**: `account1_id`, `account2_id`, `relationship_type`, `date_time`, `relationship_source_obj_id`

---

### 14. Events and Timeline

#### `tsk_event_types` (60 rows)
- **Purpose**: Types of events that can occur
- **Key Fields**: `event_type_id`, `display_name`, `super_type_id` (for event hierarchies)

#### `tsk_event_descriptions` (0 rows)
- **Purpose**: Descriptions of events
- **Key Fields**: 
  - `event_description_id`
  - `full_description`, `med_description`, `short_description`
  - `data_source_obj_id`, `content_obj_id`, `artifact_id`
  - `hash_hit`, `tagged`: Flags

#### `tsk_events` (0 rows)
- **Purpose**: Event timeline entries
- **Key Fields**: `event_id`, `event_type_id`, `event_description_id`, `time`

---

### 15. Tagging and Review

#### `tsk_tag_sets` (0 rows)
- **Purpose**: Tag set definitions
- **Key Fields**: `tag_set_id`, `name`

#### `tag_names` (0 rows)
- **Purpose**: Tag name definitions
- **Key Fields**: `tag_name_id`, `display_name`, `description`, `color`, `knownStatus`, `tag_set_id`, `rank`

#### `content_tags` (0 rows)
- **Purpose**: Tags applied to file content
- **Key Fields**: `tag_id`, `obj_id`, `tag_name_id`, `comment`, `begin_byte_offset`, `end_byte_offset`, `examiner_id`

#### `blackboard_artifact_tags` (0 rows)
- **Purpose**: Tags applied to artifacts
- **Key Fields**: `tag_id`, `artifact_id`, `tag_name_id`, `comment`, `examiner_id`

#### `review_statuses` (3 rows)
- **Purpose**: Review status definitions
- **Key Fields**: `review_status_id`, `review_status_name`, `display_name`

#### `tsk_examiners` (1 row)
- **Purpose**: Examiner/user information
- **Key Fields**: `examiner_id`, `login_name`, `display_name`

---

### 16. Ingest and Collection

#### `ingest_module_types` (5 rows)
- **Purpose**: Types of ingest modules
- **Key Fields**: `type_id`, `type_name`

#### `ingest_modules` (0 rows)
- **Purpose**: Available ingest modules
- **Key Fields**: `ingest_module_id`, `display_name`, `unique_name`, `type_id`, `version`

#### `ingest_job_status_types` (3 rows)
- **Purpose**: Status types for ingest jobs
- **Key Fields**: `type_id`, `type_name`

#### `ingest_jobs` (0 rows)
- **Purpose**: Ingest job records
- **Key Fields**: `ingest_job_id`, `obj_id`, `host_name`, `start_date_time`, `end_date_time`, `status_id`, `settings_dir`

#### `ingest_job_modules` (0 rows)
- **Purpose**: Modules used in ingest jobs
- **Key Fields**: `ingest_job_id`, `ingest_module_id`, `pipeline_position`

---

### 17. Reports

#### `reports` (0 rows)
- **Purpose**: Generated reports
- **Key Fields**: `obj_id`, `path`, `crtime`, `src_module_name`, `report_name`

---

### 18. Errors and Status

#### `ct_errors` (5 rows)
- **Purpose**: Errors encountered during processing
- **Key Fields**:
  - `id`: Error identifier
  - `data_source_id`: Which data source
  - `title`: Error title
  - `description`: Error description
  - `stack_trace`: Stack trace
  - `time_stamp`: When error occurred
  - `severity`: Error severity

#### `ct_app_info` (2 rows)
- **Purpose**: Application information
- **Key Fields**: `id`, `name`, `value`
- **Sample Data**: Schema version information ("SCHEMA_CREATED_VERSION": "4.11.0", "SCHEMA_CURRENT_VERSION": "4.11.0")

---

### 19. Lookup Tables

#### `file_collection_status_types` (14 rows)
- **Purpose**: File collection status definitions
- **Key Fields**: `collection_status_type`, `name`

#### `file_encoding_types` (2 rows)
- **Purpose**: File encoding type definitions
- **Key Fields**: `encoding_type`, `name`

---

## Key Relationships

1. **Everything links to `tsk_objects`** - This is the central hub
2. **Artifacts** → `blackboard_artifacts` → `tsk_analysis_results` (analysis)
3. **Files** → `tsk_files` → `tsk_file_attributes` (metadata)
4. **Processes** → `ct_process_config` → `ct_process_instances` → `ct_process_dlls`
5. **Accounts** → `tsk_os_accounts` → `tsk_os_account_attributes`
6. **Events** → `ct_windows_events` / `tsk_events` → `tsk_event_descriptions`
7. **Data Sources** → `data_source_info` → links to `tsk_hosts`

---

## Data Volume Summary

| Category | Table | Row Count |
|----------|-------|-----------|
| **Files** | `tsk_files` | 484,964 |
| **File Attributes** | `tsk_file_attributes` | 481,657 |
| **File Extensions** | `ct_file_ext` | 484,963 |
| **Artifacts** | `blackboard_artifacts` | 20,435 |
| **Artifact Attributes** | `blackboard_attributes` | 25,284 |
| **Process Instances** | `ct_process_instances` | 2,569 |
| **Process DLLs** | `ct_process_dlls` | 11,239 |
| **Windows Events** | `ct_windows_events` | 8,573 |
| **Source Info** | `ct_source_info` | 19,260 |
| **Analysis Results** | `tsk_analysis_results` | 4,660 |
| **User Accessed Data** | `ct_user_accessed_data` | 484 |
| **Device Instances** | `ct_device_instances` | 159 |
| **Logon Sessions** | `ct_logon_sessions` | 11 |

---

## Use Cases

This database is designed for **cyber forensics and incident response**, storing:

1. **File System Analysis**: Complete file system snapshots with metadata, hashes, timestamps
2. **Process Analysis**: Process execution history, DLLs loaded, command lines
3. **User Activity**: Logon sessions, file access, user accounts
4. **Network Activity**: Host addresses, DNS mappings, network connections
5. **Event Logs**: Windows event logs and other system logs
6. **Device Tracking**: USB and other device connections
7. **Artifact Analysis**: Automated analysis results with scoring and conclusions
8. **Timeline Reconstruction**: Event-based timeline of system activity

---

## Notes

- The database uses a hierarchical object model where everything is an object (`tsk_objects`)
- Artifacts are stored in the "blackboard" system for analysis
- Cyber Triage-specific tables (prefixed with `ct_`) extend the base Sleuth Kit functionality
- Most timestamps appear to be Unix epoch milliseconds
- The database supports tagging, review workflows, and multi-examiner collaboration
- Analysis results include automated scoring (significance, priority) and conclusions

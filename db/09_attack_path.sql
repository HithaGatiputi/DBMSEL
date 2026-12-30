-- =====================================================================
-- 09_attack_path.sql : lateral-movement attack-path graph via WITH RECURSIVE
-- Traces: source IP -> user -> device -> destination IP -> target device
--         -> sensitive file / privileged role
-- Cycle-safe using a path TEXT[] array and bounded depth (<= 6 hops).
-- =====================================================================

CREATE OR REPLACE FUNCTION fn_incident_attack_path(p_incident_id INT)
RETURNS TABLE (
    src_id     TEXT,
    src_type   TEXT,
    src_label  TEXT,
    edge_label TEXT,
    dst_id     TEXT,
    dst_type   TEXT,
    dst_label  TEXT,
    depth      INT,
    path       TEXT[],
    risk       NUMERIC
)
LANGUAGE sql STABLE AS $$
WITH RECURSIVE
base_events AS (
    SELECT e.event_id, e.event_category, COALESCE(e.risk_score, 0) AS risk,
           host(e.source_ip) AS src_ip,
           u.user_id, u.username,
           d.device_id, d.hostname,
           host(n.destination_ip) AS dst_ip, n.destination_port, n.bytes_sent,
           td.device_id AS target_device_id, td.hostname AS target_hostname,
           f.file_path, f.action_type, f.is_sensitive,
           p.old_role, p.new_role, p.method
      FROM incident_events ie
      JOIN security_events e ON e.event_id = ie.event_id
      LEFT JOIN users u ON u.user_id = e.user_id
      JOIN devices d ON d.device_id = e.device_id
      LEFT JOIN network_events n ON n.event_id = e.event_id
      LEFT JOIN devices td ON n.destination_ip IS NOT NULL AND td.ip_address = n.destination_ip
      LEFT JOIN file_access_events f ON f.event_id = e.event_id
      LEFT JOIN privilege_events p ON p.event_id = e.event_id
     WHERE ie.incident_id = p_incident_id
),
raw_edges AS (
    -- 1. Source IP -> User (initial access / login / probe)
    SELECT 'ip:' || src_ip AS s_id, 'ip' AS s_type, src_ip AS s_lbl,
           event_category AS e_lbl,
           'user:' || user_id::TEXT AS d_id, 'user' AS d_type, username AS d_lbl,
           MAX(risk) AS risk
      FROM base_events
     WHERE src_ip IS NOT NULL AND user_id IS NOT NULL
     GROUP BY src_ip, user_id, username, event_category

    UNION ALL
    -- 2. Source IP -> Device (when no user is attached)
    SELECT 'ip:' || src_ip, 'ip', src_ip,
           event_category,
           'device:' || device_id::TEXT, 'device', hostname,
           MAX(risk)
      FROM base_events
     WHERE src_ip IS NOT NULL AND user_id IS NULL
     GROUP BY src_ip, device_id, hostname, event_category

    UNION ALL
    -- 3. User -> Device (account activity on host)
    SELECT 'user:' || user_id::TEXT, 'user', username,
           event_category,
           'device:' || device_id::TEXT, 'device', hostname,
           MAX(risk)
      FROM base_events
     WHERE user_id IS NOT NULL
     GROUP BY user_id, username, device_id, hostname, event_category

    UNION ALL
    -- 4. Device -> Destination IP (outbound network / exfiltration / scan)
    SELECT 'device:' || device_id::TEXT, 'device', hostname,
           CASE WHEN bytes_sent > 1000000
                THEN event_category || ' (' || ROUND(bytes_sent / 1e6, 0)::TEXT || ' MB)'
                ELSE event_category END,
           'ip:' || dst_ip, 'ip', dst_ip || COALESCE(':' || destination_port::TEXT, ''),
           MAX(risk)
      FROM base_events
     WHERE dst_ip IS NOT NULL
     GROUP BY device_id, hostname, dst_ip, destination_port, event_category,
              CASE WHEN bytes_sent > 1000000
                   THEN event_category || ' (' || ROUND(bytes_sent / 1e6, 0)::TEXT || ' MB)'
                   ELSE event_category END

    UNION ALL
    -- 5. Destination IP -> Target Device (lateral movement to internal asset)
    SELECT 'ip:' || dst_ip, 'ip', dst_ip || COALESCE(':' || destination_port::TEXT, ''),
           'reached_host',
           'device:' || target_device_id::TEXT, 'device', target_hostname,
           MAX(risk)
      FROM base_events
     WHERE dst_ip IS NOT NULL AND target_device_id IS NOT NULL AND target_device_id <> device_id
     GROUP BY dst_ip, destination_port, target_device_id, target_hostname

    UNION ALL
    -- 6. Device -> File (especially sensitive/confidential files)
    SELECT 'device:' || device_id::TEXT, 'device', hostname,
           action_type || CASE WHEN is_sensitive THEN ' [sensitive]' ELSE '' END,
           'file:' || file_path, 'file',
           regexp_replace(file_path, '^.*/', '') || CASE WHEN is_sensitive THEN ' *' ELSE '' END,
           MAX(risk)
      FROM base_events
     WHERE file_path IS NOT NULL
     GROUP BY device_id, hostname, file_path, action_type, is_sensitive

    UNION ALL
    -- 7. User -> Privileged Role (privilege escalation)
    SELECT 'user:' || user_id::TEXT, 'user', username,
           'escalated via ' || method,
           'role:' || new_role, 'role', new_role,
           MAX(risk)
      FROM base_events
     WHERE user_id IS NOT NULL AND new_role IS NOT NULL
     GROUP BY user_id, username, new_role, method
),
edges AS (
    SELECT s_id, s_type, s_lbl, e_lbl, d_id, d_type, d_lbl, MAX(risk) AS risk
      FROM raw_edges
     WHERE s_id <> d_id
     GROUP BY s_id, s_type, s_lbl, e_lbl, d_id, d_type, d_lbl
),
roots AS (
    -- Start from nodes with no incoming edge in this incident (fallback to all IPs/users)
    SELECT DISTINCT s_id FROM edges
     WHERE s_id NOT IN (SELECT d_id FROM edges)
),
attack_path AS (
    -- Base case: first hop from each root node
    SELECT e.s_id, e.s_type, e.s_lbl, e.e_lbl, e.d_id, e.d_type, e.d_lbl,
           1 AS depth,
           ARRAY[e.s_id, e.d_id] AS path,
           e.risk
      FROM edges e
     WHERE e.s_id IN (SELECT s_id FROM roots)
        OR (NOT EXISTS (SELECT 1 FROM roots) AND e.s_type IN ('ip', 'user'))

    UNION ALL

    -- Recursive step: follow lateral movement hops with cycle prevention
    SELECT e.s_id, e.s_type, e.s_lbl, e.e_lbl, e.d_id, e.d_type, e.d_lbl,
           ap.depth + 1,
           ap.path || e.d_id,
           GREATEST(ap.risk, e.risk)
      FROM attack_path ap
      JOIN edges e ON e.s_id = ap.d_id
     WHERE ap.depth < 6
       AND NOT (e.d_id = ANY(ap.path))
)
SELECT DISTINCT ON (ap.s_id, ap.e_lbl, ap.d_id)
       ap.s_id, ap.s_type, ap.s_lbl, ap.e_lbl, ap.d_id, ap.d_type, ap.d_lbl,
       ap.depth, ap.path, ap.risk
  FROM attack_path ap
 ORDER BY ap.s_id, ap.e_lbl, ap.d_id, ap.depth;
$$;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbmsel_app') THEN
        GRANT EXECUTE ON FUNCTION fn_incident_attack_path(INT) TO dbmsel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dbmsel_ro') THEN
        GRANT EXECUTE ON FUNCTION fn_incident_attack_path(INT) TO dbmsel_ro;
    END IF;
END $$;

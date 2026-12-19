-- One graph on the Default Tree, for the guest to list (a fresh install
-- has none, and the vulnerable filter only applies to listed graphs).
INSERT INTO graph_local (id, graph_template_id, host_id, snmp_query_id, snmp_index) VALUES (1, 0, 0, 0, '');
INSERT INTO graph_templates_graph (local_graph_id, graph_template_id, title, title_cache) VALUES (1, 0, 'Lab traffic', 'Lab traffic');
INSERT INTO graph_tree_items (parent, position, graph_tree_id, local_graph_id, title, host_id) VALUES (0, 1, 1, 1, '', 0);

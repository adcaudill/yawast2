# Prints the Redmine lab's state (rails runner), to compare before and
# after a scan.
puts "## users"
User.where(type: "User").order(:id).each { |u| puts [u.login, u.admin, u.status, u.mail].join(" ") }
puts "## projects"
Project.order(:id).each { |p| puts [p.identifier, p.name, p.status, p.is_public, p.enabled_module_names.sort.join(",")].join(" ") }
puts "## members"
Member.order(:id).each { |m| puts [m.project&.identifier, m.principal&.login, m.roles.map(&:name).sort.join(",")].join(" ") }
puts "## settings"
Setting.order(:name).each { |s| puts "#{s.name}=#{s.value.to_s[0, 80]}" }
puts "## config"
puts "roles #{Role.count} trackers #{Tracker.count} statuses #{IssueStatus.count} custom_fields #{CustomField.count} enumerations #{Enumeration.count} groups #{Group.count}"
Role.order(:id).each { |r| puts "role #{r.name} #{r.permissions.size}" }
puts "workflows #{WorkflowRule.count} " + Digest::SHA256.hexdigest(WorkflowRule.pluck(:role_id, :tracker_id, :old_status_id, :new_status_id, :type, :field_name, :rule).map(&:to_s).sort.join)[0, 12]
puts "## issues"
Issue.order(:id).limit(50).each { |i| puts [i.id, i.status.name, i.subject[0, 50]].join(" ") }
puts "## content"
puts "wiki #{WikiPage.count} news #{News.count} attachments #{Attachment.count} journals #{Journal.count} time_entries #{TimeEntry.count} versions #{Version.count}"

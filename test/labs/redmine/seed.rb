# Seeds the Redmine lab (rails runner): default data, the admin's password,
# a user, a project with issues, a wiki page, and the REST API enabled.
exit if User.find_by(login: "alice")
Redmine::DefaultData::Loader.load("en") rescue nil
admin = User.find_by(login: "admin")
admin.password = admin.password_confirmation = "Scan-pass-12345"
admin.must_change_passwd = false
admin.save!
alice = User.new(firstname: "Alice", lastname: "Lab", mail: "alice@example.com")
alice.login = "alice"
alice.password = alice.password_confirmation = "Alice-pass-12345"
alice.save!
Setting.rest_api_enabled = "1"
project = Project.create!(name: "Lab Project", identifier: "lab", is_public: true)
project.enabled_module_names = %w[issue_tracking time_tracking news documents files wiki repository boards calendar gantt]
project.trackers = Tracker.all
project.save!
Member.create!(project: project, principal: alice, roles: [Role.givable.first])
["First issue", "A bug report"].each do |t|
  Issue.create!(project: project, tracker: project.trackers.first, subject: t, description: "Lab issue.", author: admin,
                status: IssueStatus.first, priority: IssuePriority.first)
end
project.wiki ||= Wiki.create!(project: project, start_page: "Wiki")
page = WikiPage.new(wiki: project.wiki, title: "Wiki")
page.content = WikiContent.new(page: page, text: "Lab wiki.", author: admin)
page.save!
News.create!(project: project, title: "Lab news", description: "Lab news.", author: admin)
puts "seeded"

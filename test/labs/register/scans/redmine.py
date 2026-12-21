#!/usr/bin/env python3
"""Redmine (port 9017) for a full scan: `seed` makes a public and a private
project with issues, a wiki page and a news item; `snapshot` prints counts
(users by status, projects, issues, journals, members, wiki pages, news,
tokens), each user's language and admin flag, and a hash of the settings,
from one rails runner call, to compare before and after a scan."""
import subprocess, sys

LAB = __file__.rsplit("/", 2)[0]
ENV = ["-e", "SECRET_KEY_BASE=lab-only-secret-key-base-8f3a0c1e5b7d9f2a4c6e8b0d2f4a6c8e"]

SEED = r'''
admin = User.find_by_login("admin"); User.current = admin
tracker = Tracker.first || Tracker.create!(name: "Bug", default_status: IssueStatus.first || IssueStatus.create!(name: "New"))
IssueStatus.create!(name: "New") if IssueStatus.count == 0
IssuePriority.create!(name: "Normal", is_default: true) if IssuePriority.count == 0
[["handbook", true], ["internal", false]].each do |ident, pub|
  p = Project.create!(name: ident.capitalize, identifier: ident, is_public: pub, enabled_module_names: %w[issue_tracking wiki news])
  p.trackers << tracker unless p.trackers.include?(tracker)
  2.times { |i| Issue.create!(project: p, tracker: tracker, author: admin, subject: "#{ident} task #{i + 1}", status: IssueStatus.first, priority: IssuePriority.default || IssuePriority.first) }
  p.wiki.save! if p.wiki.new_record?
  WikiPage.create!(wiki: p.wiki, title: "Start", content: WikiContent.new(text: "Lab wiki", author: admin))
  News.create!(project: p, title: "#{ident} news", description: "Lab news", author: admin)
end
puts "seeded"
'''

SNAP = r'''
require "digest"
puts "users #{User.where(type: "User").count}"
User.where(type: "User").group(:status).count.sort.each { |k, v| puts "users status=#{k} #{v}" }
%w[Project Issue Journal Member WikiPage News Token Attachment].each { |m| puts "#{m} #{m.constantize.count}" }
puts "settings #{Digest::MD5.hexdigest(Setting.order(:name).pluck(:name, :value).to_s)}"
User.where(type: "User").order(:id).each { |u| puts "#{u.id} #{u.login} #{u.mail} status=#{u.status} admin=#{u.admin} language=#{u.language} pref=#{Digest::MD5.hexdigest(u.pref.others.to_s)[0, 8]}" }
'''


def run(code):
    out = subprocess.run(["docker", "compose", "exec", "-T", *ENV, "redmine", "bin/rails", "runner", "-e", "production", code],
                         capture_output=True, text=True, cwd=LAB)
    print("\n".join(l for l in (out.stdout.strip() or out.stderr.strip()[-600:]).splitlines() if not l.startswith(("I, [", "W, [", "E, [", "D, ["))))


{"seed": lambda: run(SEED), "snapshot": lambda: run(SNAP)}[sys.argv[1]]()

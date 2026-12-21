#!/usr/bin/env python3
"""OpenProject (port 9026) for a full scan: `snapshot` prints counts of
users (by status), projects, work packages, memberships, roles, tokens,
webhooks, and a hash of the settings, from one rails runner call, to
compare before and after a scan. (The image seeds demo projects and work
packages, so there's no `seed`.)"""
import subprocess, sys

RUBY = r'''
require "digest"
puts "users #{User.where(type: "User").count}"
User.where(type: "User").group(:status).count.sort.each { |k, v| puts "users status=#{k} #{v}" }
puts "admins #{User.where(admin: true).count}"
puts "projects #{Project.count}"
puts "work_packages #{WorkPackage.count}"
puts "members #{Member.count}"
puts "roles #{Role.count}"
puts "tokens #{Token::Base.count rescue "-"}"
puts "webhooks #{Webhooks::Webhook.count rescue "-"}"
puts "settings #{Digest::MD5.hexdigest(Setting.order(:name).pluck(:name, :value).to_s)}"
User.where(type: "User").order(:id).each { |u| puts "#{u.id} #{u.login} #{u.mail} #{u.status} #{u.admin ? "admin" : ""} language=#{u.language} prefs=#{Digest::MD5.hexdigest(u.pref.settings.sort.to_s)[0,8]}" }
'''


def snapshot():
    out = subprocess.run(["docker", "compose", "exec", "-T", "openproject", "bash", "-c",
                          "cd /app && bundle exec rails runner -", ], input=RUBY, capture_output=True, text=True,
                         cwd=__file__.rsplit("/", 2)[0])
    print(out.stdout.strip() or out.stderr.strip()[-500:])


{"snapshot": snapshot}[sys.argv[1]]()

# Seeds the Password Pusher lab (rails runner): an admin and a user, both
# confirmed, and pushes of each kind they own.
exit if User.find_by(email: "scan@example.com")
admin = User.new(email: "scan@example.com", password: "Scan-pass-12345", password_confirmation: "Scan-pass-12345", admin: true)
admin.skip_confirmation!
admin.save!
alice = User.new(email: "alice@example.com", password: "Alice-pass-12345", password_confirmation: "Alice-pass-12345")
alice.skip_confirmation!
alice.save!
[[admin, "lab-admin-push"], [alice, "lab-alice-push"]].each do |user, token|
  Password.create!(payload: "lab secret for #{user.email}", note: "lab note", expire_after_days: 30, expire_after_views: 50,
                   url_token: token, user: user, retrieval_step: false, deletable_by_viewer: true)
end
begin
  Url.create!(payload: "https://example.com/lab", expire_after_days: 30, expire_after_views: 50, url_token: "lab-url-push", user: admin)
rescue => e
  puts "no url push: #{e.message}"
end
puts "seeded"

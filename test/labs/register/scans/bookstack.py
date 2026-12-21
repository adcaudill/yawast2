#!/usr/bin/env python3
"""BookStack (port 9016) for a full scan: `seed` makes a shelf, a book with
a chapter and two pages, and a comment, as siteadmin (through artisan
tinker); `snapshot` prints counts of users, roles, role assignments,
entities, revisions, comments, API tokens, and a hash of the settings,
with the user list, from MariaDB, to compare before and after a scan."""
import subprocess, sys

LAB = __file__.rsplit("/", 2)[0]

SEED = r'''
$u = \BookStack\Users\Models\User::where("email", "siteadmin@lab.test")->first();
auth()->login($u);
$books = app(\BookStack\Entities\Repos\BookRepo::class);
$chapters = app(\BookStack\Entities\Repos\ChapterRepo::class);
$pages = app(\BookStack\Entities\Repos\PageRepo::class);
$shelves = app(\BookStack\Entities\Repos\BookshelfRepo::class);
$book = $books->create(["name" => "Handbook", "description_html" => "<p>The lab's handbook.</p>"]);
$chapter = $chapters->create(["name" => "Onboarding", "description_html" => "<p>First steps.</p>"], $book);
foreach (["Getting started", "Accounts and access"] as $name) {
    $draft = $pages->getNewDraftPage($chapter);
    $pages->publishDraft($draft, ["name" => $name, "html" => "<p>" . $name . ": lab content.</p>"]);
}
$shelves->create(["name" => "Team", "description_html" => "<p>Team docs.</p>"], [$book->id]);
echo "seeded book " . $book->id;
'''

SQL = """
SELECT 'users', COUNT(*) FROM users UNION ALL
SELECT 'email_confirmed', SUM(email_confirmed) FROM users UNION ALL
SELECT 'roles', COUNT(*) FROM roles UNION ALL
SELECT 'role_user', COUNT(*) FROM role_user UNION ALL
SELECT 'entity_permissions', COUNT(*) FROM entity_permissions UNION ALL
SELECT 'books', COUNT(*) FROM books UNION ALL
SELECT 'chapters', COUNT(*) FROM chapters UNION ALL
SELECT 'pages', COUNT(*) FROM pages WHERE draft = 0 UNION ALL
SELECT 'drafts', COUNT(*) FROM pages WHERE draft = 1 UNION ALL
SELECT 'revisions', COUNT(*) FROM page_revisions UNION ALL
SELECT 'bookshelves', COUNT(*) FROM bookshelves UNION ALL
SELECT 'comments', COUNT(*) FROM comments UNION ALL
SELECT 'api_tokens', COUNT(*) FROM api_tokens UNION ALL
SELECT 'webhooks', COUNT(*) FROM webhooks UNION ALL
SELECT 'settings', MD5(GROUP_CONCAT(setting_key, '=', value ORDER BY setting_key)) FROM settings WHERE setting_key NOT LIKE 'user:%';
SELECT u.id, u.email, u.email_confirmed, GROUP_CONCAT(r.display_name) FROM users u LEFT JOIN role_user ru ON ru.user_id = u.id
  LEFT JOIN roles r ON r.id = ru.role_id GROUP BY u.id ORDER BY u.id;
"""


def seed():
    out = subprocess.run(["docker", "compose", "exec", "-T", "bookstack", "php", "/app/www/artisan", "tinker", "--execute", SEED],
                         capture_output=True, text=True, cwd=LAB)
    print((out.stdout + out.stderr).strip()[-400:])


def snapshot():
    out = subprocess.run(["docker", "compose", "exec", "-T", "mariadb", "mariadb", "-ulab", "-plab-only-db", "-N", "bookstack", "-e", SQL],
                         capture_output=True, text=True, cwd=LAB)
    print(out.stdout.strip() or out.stderr.strip())


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()

# OWASP Benchmark for Java 1.2, built from its repository at a pinned commit.
FROM maven:3.9-eclipse-temurin-17
RUN apt-get update && apt-get install -y -q git && rm -rf /var/lib/apt/lists/*
WORKDIR /owasp
RUN git init -q bench && cd bench \
 && git fetch -q --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git 86d670ff5ef683a73ba81926c7ba69412e77d364 \
 && git checkout -q FETCH_HEAD && git update-ref refs/remotes/origin/master FETCH_HEAD
WORKDIR /owasp/bench
RUN mvn -q -B initialize && mvn -q -B clean package cargo:install -Pdeploy -Drunenv=remote
# One start fetches what the run itself needs.
RUN timeout 90 mvn -B cargo:run -Pdeploy -Drunenv=remote >/tmp/first.log 2>&1; tail -5 /tmp/first.log
CMD ["mvn", "-B", "package", "cargo:run", "-Pdeploy", "-Drunenv=remote"]

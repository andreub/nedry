# For the tests that need a real systemd.
FROM nedry-dev
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd dbus procps git jq openssh-client openssh-server >/dev/null && rm -rf /var/lib/apt/lists/*
CMD ["/lib/systemd/systemd"]

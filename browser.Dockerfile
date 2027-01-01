FROM nedry-dev
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends chromium openssh-client nodejs fonts-dejavu-core >/dev/null && rm -rf /var/lib/apt/lists/*

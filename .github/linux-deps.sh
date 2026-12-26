#!/bin/sh
# Libraries GPUI needs to build on Ubuntu.
set -eu
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libasound2-dev libfontconfig-dev libfreetype-dev libssl-dev libudev-dev \
  libvulkan1 libwayland-dev libx11-xcb-dev libxcb1-dev libxkbcommon-dev \
  libxkbcommon-x11-dev

#!/bin/sh
# Show the lab SSH and Gitea listeners.
ss -lnt | awk 'NR==1 || /:22([^0-9]|$)|:2222([^0-9]|$)|:2223([^0-9]|$)|:2224([^0-9]|$)|:3000([^0-9]|$)/'

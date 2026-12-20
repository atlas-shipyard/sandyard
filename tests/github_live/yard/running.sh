# Runs inside a live yard while the owner's other commands are tried from outside. It says every
# two seconds whether it reaches api.github.com, which is on no list at the start.
for _ in $(seq 150); do
    echo "reach: $(curl -sS --max-time 5 -o /dev/null -w '%{http_code} %{http_connect}' https://api.github.com/zen 2>/dev/null)"
    sleep 2
done

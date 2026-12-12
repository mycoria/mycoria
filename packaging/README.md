# Packaging

# Linux System Service

Run Mycoria as a Linux systemd service, with its config, identity and state
in `/opt/mycoria`:

    /opt/mycoria/mycoria config generate --dir /opt/mycoria
    cp packaging/mycoria.service /etc/systemd/system/mycoria.service
    systemctl enable mycoria
    systemctl start mycoria
    journalctl -fu mycoria

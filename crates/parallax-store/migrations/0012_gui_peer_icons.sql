-- The device icon chosen for a peer in the web GUI (laptop, phone, ...). Presentation only: the
-- gateway's configuration doesn't know or care what kind of device a peer is.
CREATE TABLE gui_peer_icons (
    peer TEXT PRIMARY KEY,
    icon TEXT NOT NULL
);

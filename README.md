# Beak channel SDK for Huawei WeLink

This Go module connects a Huawei WeLink enterprise application robot to a Beak Agent. It supports direct messages, group mentions, and image and file attachments.

Configure the robot ID and its `client_secret` in Beak. After saving the channel, copy its HTTPS callback URL to the robot's message receiving URL in WeLink. The connector obtains and caches the access token and handles message encryption and decryption.

Import `github.com/GuanceCloud/beak-agent-channel-welink` and call `welink.NewConnector()` to obtain the connector. The shared channel interface types are in the `sdk` subpackage.

Run the module tests with `go test ./...`. They use a simulated platform and require no tenant credentials.

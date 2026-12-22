# NeuVector

NeuVector vulnerability scan adapter for the SUSE NeuVector Container Security Platform.

## Controller compatibility and scan concurrency

To use free scan slots across all scanners, pair the registry adapter with a NeuVector controller build that includes [NeuVector #3111](https://github.com/neuvector/neuvector/pull/3111). For a NeuVector 5.7.1 deployment, verify that the controller build includes this change. No scanner upgrade is required for this feature.

A controller with this change reports aggregate free slots as `AvailableScanCredits`. Without positive credits, the adapter falls back to its legacy `MaxScanners` gate. Older controllers, including 5.7.0, can still scan images, but the legacy gate may leave scanner slots unused.

# Bugs & Issues
Please submit bugs and issues to [neuvector/neuvector](//github.com/neuvector/neuvector/issues) with a title starting with `[SADP] `.

Or just [click here](//github.com/neuvector/neuvector/issues/new?title=%5BSADP%5D%20) to create a new issue.

# License

Copyright © 2016-2025 [SUSE](https://www.suse.com/products/rancher/security/). All Rights Reserved

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

[http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0)

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.


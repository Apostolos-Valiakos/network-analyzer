# ==================================================================================
#
#       Copyright (c) 2020 Samsung Electronics Co., Ltd. All Rights Reserved.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#          http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ==================================================================================
#
# Modified for the PENM O-RAN testbed (deploy/k8s-oran/images/hw-python):
# ric-app-hw-python commit b06ff0b303 src/manager/SdlManager.py, with both
# reads wrapped in try/except. e2mgr stores the e2Manager "GNB"/"ENB" keys in
# its own (protobuf) format; sdl_find_and_get() decodes them as msgpack and
# raises once a node is registered, which stopped the xApp in _post_init.

from ricxappframe.xapp_frame import RMRXapp
import json
from ._BaseManager import _BaseManager


class SdlManager(_BaseManager):

    __namespace = "e2Manager"

    def __init__(self, rmr_xapp: RMRXapp):
        super().__init__(rmr_xapp)

    def _find_and_log(self, prefix):
        try:
            found = self._rmr_xapp.sdl_find_and_get(self.__namespace, prefix)
            self.logger.info("SdlManager:: {} entries: {}".format(prefix, json.dumps(found)))
        except Exception as err:  # e2mgr's entries are not msgpack
            self.logger.warning("SdlManager:: could not read {} entries from SDL namespace {}: {}".format(
                prefix, self.__namespace, err))

    def sdlGetGnbList(self):
        self._find_and_log("GNB")

    def sdlGetEnbList(self):
        self._find_and_log("ENB")

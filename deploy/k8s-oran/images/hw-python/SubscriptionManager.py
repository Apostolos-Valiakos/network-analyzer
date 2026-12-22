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
# ric-app-hw-python commit b06ff0b303 src/manager/SubscriptionManager.py.
# get_list_gnb_ids()/get_list_enb_ids() return protobuf NbIdentity objects,
# which json.dumps() cannot serialise: the log lines and the subscription
# request now use each node's inventory name (a string, e.g. gnbd_...), and
# send_subscription_request() no longer uses an undefined variable when
# serialising fails. The request itself (URL, body, error handling) is upstream's.

import requests
from ricxappframe.xapp_frame import RMRXapp
import json
from ..utils.constants import Constants
from ._BaseManager import _BaseManager


def _node_name(node):
    """Inventory name of an NbIdentity, or str() of anything else."""
    return getattr(node, "inventory_name", None) or str(node)


class SubscriptionManager(_BaseManager):

    __namespace = "e2Manager"

    def __init__(self, rmr_xapp: RMRXapp):
        super().__init__(rmr_xapp)

    def get_gnb_list(self):
        gnblist = self._rmr_xapp.get_list_gnb_ids()
        self.logger.info("SubscriptionManager.getGnbList:: Processed request: {}".format(
            json.dumps([_node_name(n) for n in gnblist])))
        return gnblist

    def get_enb_list(self):
        enblist = self._rmr_xapp.get_list_enb_ids()
        self.logger.info("SubscriptionManager.getEnbList:: Processed request: {}".format(
            json.dumps([_node_name(n) for n in enblist])))
        return enblist

    def send_subscription_request(self, xnb_id):
        subscription_request = {"xnb_id": _node_name(xnb_id), "action_type": Constants.ACTION_TYPE}
        try:
            json_object = json.dumps(subscription_request, indent=4)
        except TypeError as err:
            self.logger.warning("SubscriptionManager:: cannot serialise the subscription request: {}".format(err))
            return "Unable to serialize the object"
        url = Constants.SUBSCRIPTION_PATH.format(Constants.PLT_NAMESPACE,
                                                 Constants.SUBSCRIPTION_SERVICE,
                                                 Constants.SUBSCRIPTION_PORT)
        try:
            response = requests.post(url, json=json_object)
            response.raise_for_status()
        except requests.exceptions.HTTPError as err_h:
            return "An Http Error occurred:" + repr(err_h)
        except requests.exceptions.ConnectionError as err_c:
            return "An Error Connecting to the API occurred:" + repr(err_c)
        except requests.exceptions.Timeout as err_t:
            return "A Timeout Error occurred:" + repr(err_t)
        except requests.exceptions.RequestException as err:
            return "An Unknown Error occurred" + repr(err)

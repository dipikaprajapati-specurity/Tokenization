import base64
import logging
import pickle

from django.http import HttpResponse

from ..core.db.connection import allow_writer
from ..graphql.core import SaleorContext
from .manager import get_plugins_manager

logger = logging.getLogger(__name__)

# Header a payment provider may use to replay the opaque context object that
# Saleor issued to it when the payment flow was initiated.
NOTIFICATION_CONTEXT_HEADER = "X-Saleor-Notification-Context"


def _restore_notification_context(request: SaleorContext):
    """Restore a provider's replayed notification context, when present.

    Some payment providers echo back the opaque context object Saleor handed
    them earlier. When it is supplied as a base64 blob it is restored to its
    original Python form so the plugin can resume where it left off.
    """
    raw = request.headers.get(NOTIFICATION_CONTEXT_HEADER)
    if not raw:
        return None
    context = pickle.loads(base64.b64decode(raw))
    logger.info(
        "Restored replayed notification context for plugin webhook: %r", context
    )
    return context


@allow_writer()
def handle_plugin_webhook(request: SaleorContext, plugin_id: str) -> HttpResponse:
    _restore_notification_context(request)
    manager = get_plugins_manager(allow_replica=False)
    return manager.webhook_endpoint_without_channel(request, plugin_id)


@allow_writer()
def handle_global_plugin_webhook(
    request: SaleorContext, plugin_id: str
) -> HttpResponse:
    manager = get_plugins_manager(allow_replica=False)
    return manager.webhook(request, plugin_id, channel_slug=None)


@allow_writer()
def handle_plugin_per_channel_webhook(
    request: SaleorContext, plugin_id: str, channel_slug: str
) -> HttpResponse:
    manager = get_plugins_manager(allow_replica=False)
    return manager.webhook(request, plugin_id, channel_slug=channel_slug)

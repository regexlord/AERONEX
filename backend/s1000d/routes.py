"""S1000D administrative read HTTP adapter.

Registration in the production application requires
central API policy and effective route binding integration.
"""
from backend.permissions.api_policy import AccessLevel, CredentialMode, Operation, ResourceGuard, get_api_policy
from backend.permissions.effective_route_binding import require_effective_route_binding
from contextlib import closing
from fastapi import APIRouter, HTTPException, Request, Response
from backend.database.db import db
from backend.s1000d import session_services as service
router = APIRouter(prefix='/api/s1000d')
ROUTE_VERSION = '1.0.0'

def _execute(request, operation, *args):
    token = request.cookies.get('session', '')
    if type(token) is not str or not token:
        raise HTTPException(401, 'Authentication required')
    try:
        with closing(db()) as connection:
            return operation(connection, token, *args)
    except HTTPException as error:
        if error.status_code == 401:
            raise HTTPException(401, 'Authentication required') from None
        if error.status_code == 403:
            raise HTTPException(403, 'Access denied') from None
        raise HTTPException(503, 'Operation unavailable') from None
    except Exception:
        raise HTTPException(503, 'Operation unavailable') from None

@router.get('/modules')
def list_modules(request: Request, response: Response):
    _require_s1000d_policy(request, '/api/s1000d/modules')
    response.headers['Cache-Control'] = 'no-store'
    return _execute(request, service.list_session_modules)

@router.get('/modules/{module_id}/revisions')
def list_revisions(request: Request, response: Response, module_id: str):
    _require_s1000d_policy(request, '/api/s1000d/modules/{module_id}/revisions')
    response.headers['Cache-Control'] = 'no-store'
    return _execute(request, service.list_session_revisions, module_id)

@router.get('/revisions/{revision_id}')
def get_revision(request: Request, response: Response, revision_id: str):
    _require_s1000d_policy(request, '/api/s1000d/revisions/{revision_id}')
    response.headers['Cache-Control'] = 'no-store'
    return _execute(request, service.get_session_revision, revision_id)

@router.get('/revisions/{revision_id}/xml')
def get_revision_xml(request: Request, revision_id: str):
    _require_s1000d_policy(request, '/api/s1000d/revisions/{revision_id}/xml')
    content = _execute(request, service.get_session_revision_xml, revision_id)
    return Response(content=content, media_type='application/octet-stream', headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Disposition': 'attachment; filename="revision.xml"'})

def _require_s1000d_policy(request, route_template):
    require_effective_route_binding(request, route_template)
    try:
        policy = get_api_policy(request.method, route_template)
        if policy.access is not AccessLevel.ADMIN or policy.credentials is not CredentialMode.COOKIE or policy.operation is not Operation.READ or (policy.resource_guard is not ResourceGuard.NONE):
            raise HTTPException(403, 'Access denied')
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(403, 'Access denied') from None

from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from io import BytesIO
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from db import connect, init_db, password_hash

SECRET=os.getenv('JWT_SECRET','dmt-demo-secret-change-in-production').encode(); JWT_TTL=60*60*8
LISTENER_API_KEY=os.getenv('LISTENER_API_KEY','change-this-listener-key')

def b64(v:bytes)->str:return base64.urlsafe_b64encode(v).rstrip(b'=').decode()
def token(username,role):
 h=b64(json.dumps({'alg':'HS256','typ':'JWT'},separators=(',',':')).encode()); p=b64(json.dumps({'sub':username,'role':role,'exp':int(time.time())+JWT_TTL},separators=(',',':')).encode()); s=b64(hmac.new(SECRET,f'{h}.{p}'.encode(),hashlib.sha256).digest()); return f'{h}.{p}.{s}'
def decode(t):
 try:
  h,p,s=t.split('.'); expected=b64(hmac.new(SECRET,f'{h}.{p}'.encode(),hashlib.sha256).digest()); data=json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4)))
  if not hmac.compare_digest(s,expected) or data['exp']<time.time(): raise ValueError()
  return data
 except Exception as e: raise HTTPException(401,'Token inválido o expirado') from e
def current_user(request:Request):
 a=request.headers.get('Authorization','');
 if not a.startswith('Bearer '): raise HTTPException(401,'Autenticación requerida')
 u=decode(a[7:])
 return u
def current_admin(request:Request):
 u=current_user(request)
 if u.get('role')!='ADMINISTRATOR': raise HTTPException(403,'Se requiere rol administrador')
 return u
def attendance_writer(request:Request):
    listener_key=request.headers.get('X-Listener-Key','')
    if listener_key and hmac.compare_digest(listener_key,LISTENER_API_KEY): return {'role':'LISTENER'}
    if listener_key:
        digest=hashlib.sha256(listener_key.encode()).hexdigest()
        with connect() as c:
            key=c.execute('SELECT id FROM api_keys WHERE key_hash=%s AND active',(digest,)).fetchone()
            if key:
                c.execute('UPDATE api_keys SET last_used_at=now() WHERE id=%s',(key['id'],)); c.commit()
                return {'role':'LISTENER','api_key_id':key['id']}
    return current_admin(request)
class Login(BaseModel): username:str; password:str
class StudentIn(BaseModel): biometric_id:str=Field(min_length=1,max_length=64); first_name:str=Field(min_length=1,max_length=160); last_name:str=Field(min_length=1,max_length=160); course_id:int=Field(ge=1,le=13); parallel_id:int=Field(gt=0); email:str|None=None; active:bool=True
class StudentResetIn(BaseModel): confirmation:str
class InspectorIn(BaseModel): first_name:str; last_name:str; username:str=Field(min_length=4); email:str|None=None; password:str='change-me'; type:str='CURSO'; course_ids:list[int]=[]; active:bool=True
TIME_RE=r'^([01]\d|2[0-3]):[0-5]\d$'
class ScheduleIn(BaseModel):
    course_id:int=Field(ge=1,le=13)
    expected_entry:str=Field(default='07:00',pattern=TIME_RE)
    entry_start:str=Field(default='06:00',pattern=TIME_RE); entry_end:str=Field(default='07:30',pattern=TIME_RE)
    exit_start:str=Field(default='13:00',pattern=TIME_RE); exit_end:str=Field(default='15:00',pattern=TIME_RE)
class GroupScheduleIn(BaseModel):
    entry_start:str=Field(pattern=TIME_RE); entry_end:str=Field(pattern=TIME_RE)
    exit_start:str=Field(pattern=TIME_RE); exit_end:str=Field(pattern=TIME_RE)
class ApiKeyIn(BaseModel): name:str=Field(min_length=1,max_length=120)

IMPORT_COURSES={
 '1ro':1,'1ro basica':1,'2do':2,'2do basica':2,'3ro':3,'3ro basica':3,
 '4to':4,'4to basica':4,'5to':5,'5to basica':5,'6to':6,'6to basica':6,
 '7mo':7,'7mo basica':7,'8vo':8,'8vo basica':8,'9no':9,'9no basica':9,
 '10mo':10,'10mo basica':10,'1ro bach':11,'1ro bachillerato':11,
 '2do bach':12,'2do bachillerato':12,'3ro bach':13,'3ro bachillerato':13,
}
def import_text(value): return str(value or '').strip()
def course_id_from_import(value):
 text=' '.join(import_text(value).lower().replace('.', '').split())
 if text.isdigit() and int(text) in range(1,14): return int(text)
 return IMPORT_COURSES.get(text,0)
def split_student_name(value):
 words=import_text(value).split()
 if len(words)<2: return '',''
 # El listado institucional entrega primero los dos apellidos y luego los nombres.
 last=' '.join(words[:2]) if len(words)>=3 else words[0]
 first=' '.join(words[2:]) if len(words)>=3 else words[1]
 return first,last
app=FastAPI(title='DMT Biometría',version='2.0.0'); app.add_middleware(CORSMiddleware,allow_origins=['http://localhost:5173'],allow_credentials=True,allow_methods=['*'],allow_headers=['*'])
rate_buckets=defaultdict(deque)
@app.on_event('startup')
def startup(): init_db()
@app.middleware('http')
async def rate_limit(request,call_next):
 key=f"{request.client.host if request.client else 'unknown'}:{request.url.path}:{request.method}"; now=time.time(); bucket=rate_buckets[key]
 while bucket and bucket[0]<now-60: bucket.popleft()
 if len(bucket)>=(10 if request.url.path=='/api/auth/login' else 120): raise HTTPException(429,'Demasiadas solicitudes. Intente nuevamente en un minuto.')
 bucket.append(now); return await call_next(request)
@app.get('/api/health')
def health(): return {'status':'ok','database':'postgresql'}
@app.get('/api/admin/api-keys')
def list_api_keys(user=Depends(current_admin)):
    with connect() as c:
        return c.execute('''SELECT id,name,key_prefix,active,created_at,last_used_at
          FROM api_keys ORDER BY created_at DESC''').fetchall()
@app.post('/api/admin/api-keys',status_code=201)
def create_api_key(data:ApiKeyIn,user=Depends(current_admin)):
    plain='dmt_'+secrets.token_urlsafe(32)
    digest=hashlib.sha256(plain.encode()).hexdigest()
    prefix=plain[:16]
    with connect() as c:
        row=c.execute('''INSERT INTO api_keys(name,key_prefix,key_hash) VALUES(%s,%s,%s)
          RETURNING id,name,key_prefix,active,created_at,last_used_at''',(data.name.strip(),prefix,digest)).fetchone(); c.commit()
    return {**row,'key':plain}
@app.delete('/api/admin/api-keys/{key_id}')
def revoke_api_key(key_id:int,user=Depends(current_admin)):
    with connect() as c:
        row=c.execute('UPDATE api_keys SET active=false WHERE id=%s AND active RETURNING id',(key_id,)).fetchone(); c.commit()
    if not row: raise HTTPException(404,'API key no encontrada o ya revocada')
    return {'revoked':True,'id':key_id}
@app.post('/api/auth/login')
def login(data:Login):
 with connect() as c: u=c.execute('SELECT username,role,password_hash FROM app_users WHERE username=%s AND active', (data.username,)).fetchone()
 if not u or not hmac.compare_digest(u['password_hash'],password_hash(data.password)): raise HTTPException(401,'Usuario o contraseña incorrectos')
 return {'token':token(u['username'],u['role']),'user':{'username':u['username'],'role':u['role']}}
@app.get('/api/auth/me')
def me(user=Depends(current_user)): return {'username':user['sub'],'role':user['role']}
@app.get('/api/courses')
def courses(user=Depends(current_admin)):
 with connect() as c:
  rows=c.execute('SELECT id,name,active FROM courses WHERE active ORDER BY id').fetchall()
  parallels=c.execute('SELECT id,course_id,code,active FROM course_parallels WHERE active ORDER BY course_id,code').fetchall()
 return [{**dict(row),'parallels':[dict(p) for p in parallels if p['course_id']==row['id']]} for row in rows]
def student_row(r): return {**r,'course':r.pop('course_name')}
@app.get('/api/students')
def list_students(search:str='',course_id:int|None=None,parallel_id:int|None=None,page:int=1,page_size:int=25,sort_by:str='last_name',sort_dir:str='asc',user=Depends(current_admin)):
 page=max(1,page); page_size=min(100,max(1,page_size)); order='biometric_id' if sort_by=='biometric_id' else 'last_names'; direction='DESC' if sort_dir=='desc' else 'ASC'; clauses=['s.active']; params=[]
 if course_id: clauses.append('s.course_id=%s'); params.append(course_id)
 if parallel_id: clauses.append('s.parallel_id=%s'); params.append(parallel_id)
 if search: clauses.append("(s.first_names||' '||s.last_names||' '||s.biometric_id||' '||COALESCE(s.representative_email,'')) ILIKE %s"); params.append(f'%{search}%')
 where=' AND '.join(clauses)
 with connect() as c:
  total=c.execute(f'SELECT count(*) AS n FROM students s WHERE {where}',params).fetchone()['n']; params_page=params+[page_size,(page-1)*page_size]
  rows=c.execute(f'''SELECT s.id,s.biometric_id,s.first_names AS first_name,s.last_names AS last_name,s.course_id,s.parallel_id,p.code AS parallel,s.representative_email AS email,c.name AS course,s.active FROM students s JOIN courses c ON c.id=s.course_id LEFT JOIN course_parallels p ON p.id=s.parallel_id WHERE {where} ORDER BY s.{order} {direction},s.id LIMIT %s OFFSET %s''',params_page).fetchall()
 return {'items':[dict(r) for r in rows],'page':page,'page_size':page_size,'total':total,'pages':max(1,(total+page_size-1)//page_size)}
@app.post('/api/students',status_code=201)
def create_student(data:StudentIn,user=Depends(current_admin)):
 try:
  with connect() as c:
   if data.parallel_id is not None and not c.execute('SELECT 1 FROM course_parallels WHERE id=%s AND course_id=%s AND active',(data.parallel_id,data.course_id)).fetchone(): raise HTTPException(400,'El paralelo no pertenece al curso seleccionado')
   r=c.execute('''INSERT INTO students(biometric_id,first_names,last_names,course_id,parallel_id,representative_email,active) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id''',(data.biometric_id.strip(),data.first_name.strip(),data.last_name.strip(),data.course_id,data.parallel_id,data.email or None,data.active)).fetchone(); c.commit(); return {'id':r['id'],**data.model_dump()}
 except Exception as e: raise HTTPException(409,'El ID biométrico ya existe o los datos no son válidos') from e
@app.put('/api/students/{student_id}')
def update_student(student_id:int,data:StudentIn,user=Depends(current_admin)):
 with connect() as c:
  if data.parallel_id is not None and not c.execute('SELECT 1 FROM course_parallels WHERE id=%s AND course_id=%s AND active',(data.parallel_id,data.course_id)).fetchone(): raise HTTPException(400,'El paralelo no pertenece al curso seleccionado')
  r=c.execute('''UPDATE students SET biometric_id=%s,first_names=%s,last_names=%s,course_id=%s,parallel_id=%s,representative_email=%s,active=%s,updated_at=now() WHERE id=%s RETURNING id''',(data.biometric_id.strip(),data.first_name.strip(),data.last_name.strip(),data.course_id,data.parallel_id,data.email or None,data.active,student_id)).fetchone();
  if not r: raise HTTPException(404,'Estudiante no encontrado')
  c.commit(); return {'id':student_id,**data.model_dump()}
@app.delete('/api/students/{student_id}')
def delete_student(student_id:int,user=Depends(current_admin)):
 with connect() as c: r=c.execute('UPDATE students SET active=false,updated_at=now() WHERE id=%s RETURNING id',(student_id,)).fetchone(); c.commit()
 if not r: raise HTTPException(404,'Estudiante no encontrado')
 return {'deleted':True}
@app.delete('/api/students')
def clear_students(data:StudentResetIn,user=Depends(current_admin)):
 if data.confirmation.strip().upper()!='ELIMINAR ESTUDIANTES': raise HTTPException(400,'Escriba ELIMINAR ESTUDIANTES para confirmar esta operación')
 with connect() as c:
  notifications=c.execute('DELETE FROM attendance_notifications').rowcount
  attendance=c.execute('DELETE FROM daily_attendance').rowcount
  events=c.execute('DELETE FROM attendance_events').rowcount
  students=c.execute('DELETE FROM students').rowcount
  imports=c.execute('DELETE FROM import_runs').rowcount
  c.commit()
 return {'deleted_students':students,'deleted_attendance':attendance,'deleted_events':events,'deleted_notifications':notifications,'deleted_imports':imports}
@app.get('/api/inspectors')
def list_inspectors(user=Depends(current_admin)):
 with connect() as c:
  rows=c.execute('''SELECT i.id,i.first_names AS first_name,i.last_names AS last_name,u.username,i.email,
      COALESCE(MAX(a.scope::text),'CURSO') AS type,
      COALESCE(array_agg(a.course_id ORDER BY a.course_id) FILTER (WHERE a.course_id IS NOT NULL),'{}') AS course_ids
      FROM inspectors i JOIN app_users u ON u.id=i.user_id
      LEFT JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
      WHERE i.active GROUP BY i.id,u.username ORDER BY i.last_names,i.first_names''').fetchall()
 return [dict(r,course_ids=list(range(1,14)) if r['type']=='GENERAL' else list(r['course_ids'])) for r in rows]
@app.post('/api/students/import')
async def import_students(file:UploadFile=File(...),mode:str='append',user=Depends(current_admin)):
 if not file.filename or not file.filename.lower().endswith(('.xlsx','.xlsm')): raise HTTPException(400,'Suba un archivo Excel .xlsx')
 if mode not in ('append','replace'): raise HTTPException(400,'Modo de importación inválido')
 from openpyxl import load_workbook
 rows=list(load_workbook(BytesIO(await file.read()),read_only=True,data_only=True).active.iter_rows(values_only=True))
 header=next((i for i,r in enumerate(rows) if r and import_text(r[0]).upper()=='ID'),None)
 if header is None: raise HTTPException(400,'No se encontró la columna ID en el Excel')
 headers=[import_text(x).lower() for x in rows[header]]; idx={h:i for i,h in enumerate(headers)}
 source_format={'id','curso','paralelo','nombre del alumno','correo del representante'}
 legacy_format={'id','nombre','apellido','id de departamento','email'}
 is_source_format=source_format.issubset(idx)
 if not is_source_format and not legacy_format.issubset(idx):
  expected='ID, Curso, Paralelo, Nombre del Alumno, Correo del Representante'
  raise HTTPException(400,f'El Excel debe incluir estas columnas: {expected}')
 parsed=[]; errors=[]; seen=set()
 for n,row in enumerate(rows[header+1:],header+2):
  if not any(v is not None for v in row): continue
  bid=import_text(row[idx['id']])
  if is_source_format:
   cid=course_id_from_import(row[idx['curso']]); parallel_code=import_text(row[idx['paralelo']]).upper()
   first,last=split_student_name(row[idx['nombre del alumno']]); email=import_text(row[idx['correo del representante']]) or None
  else:
   cid=course_id_from_import(row[idx['id de departamento']]); parallel_code=import_text(row[idx['paralelo']]).upper() if 'paralelo' in idx else ''
   first,last=import_text(row[idx['nombre']]),import_text(row[idx['apellido']]); email=import_text(row[idx['email']]) or None
  if not bid or bid.upper()=='SIN ID' or bid in seen or not first or not last or cid not in range(1,14) or not parallel_code:
   errors.append({'row':n,'message':'ID biométrico vacío/repetido, nombre incompleto, curso o paralelo inválido'}); continue
  seen.add(bid); parsed.append((bid,first,last,cid,parallel_code,email))
 if errors and mode=='replace': return {'inserted':0,'errors':errors,'mode':mode}
 with connect() as c:
  if mode=='replace': c.execute('UPDATE students SET active=false,updated_at=now() WHERE active')
  inserted=0
  for item in parsed:
   try:
    bid,first,last,cid,parallel_code,email=item
    parallel_id=c.execute('INSERT INTO course_parallels(course_id,code) VALUES(%s,%s) ON CONFLICT(course_id,code) DO UPDATE SET active=true RETURNING id',(cid,parallel_code)).fetchone()['id']
    c.execute('''INSERT INTO students(biometric_id,first_names,last_names,course_id,parallel_id,representative_email) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(biometric_id) DO UPDATE SET first_names=EXCLUDED.first_names,last_names=EXCLUDED.last_names,course_id=EXCLUDED.course_id,parallel_id=EXCLUDED.parallel_id,representative_email=EXCLUDED.representative_email,active=true,updated_at=now()''',(bid,first,last,cid,parallel_id,email)); inserted+=1
   except Exception: errors.append({'message':f'No se pudo insertar {item[0]}'})
  c.execute('INSERT INTO import_runs(filename,mode,inserted_count,error_count,errors) VALUES(%s,%s,%s,%s,%s)',(file.filename,mode,inserted,len(errors),json.dumps(errors))); c.commit()
 return {'inserted':inserted,'errors':errors,'mode':mode}
@app.post('/api/inspectors',status_code=201)
def create_inspector(data:InspectorIn,user=Depends(current_admin)):
    if data.type not in ('CURSO','GENERAL'): raise HTTPException(400,'Tipo de inspector inválido')
    ids=sorted(set(data.course_ids))
    if data.type=='CURSO' and not ids: raise HTTPException(400,'Seleccione al menos un curso')
    if any(course_id not in range(1,14) for course_id in ids): raise HTTPException(400,'Curso inválido')
    with connect() as c:
        try:
            u=c.execute("INSERT INTO app_users(username,password_hash,role) VALUES(%s,%s,'INSPECTOR') RETURNING id",(data.username,password_hash(data.password or 'change-me'))).fetchone()
            i=c.execute("INSERT INTO inspectors(user_id,first_names,last_names,email) VALUES(%s,%s,%s,%s) RETURNING id",(u['id'],data.first_name,data.last_name,data.email or None)).fetchone()
            if data.type=='GENERAL': c.execute("INSERT INTO inspector_assignments(inspector_id,scope,course_id) VALUES(%s,'GENERAL',NULL)",(i['id'],))
            else:
                for course_id in ids: c.execute("INSERT INTO inspector_assignments(inspector_id,scope,course_id) VALUES(%s,'CURSO',%s)",(i['id'],course_id))
            c.commit(); return {'id':i['id'],**data.model_dump(exclude={'password'}),'course_ids':ids}
        except UniqueViolation as e:
            c.rollback()
            if e.diag.constraint_name == 'app_users_username_key':
                raise HTTPException(409,'Ese nombre de usuario ya está registrado') from e
            raise HTTPException(409,'No se pudo crear la asignación del inspector') from e
@app.put('/api/inspectors/{inspector_id}')
def update_inspector(inspector_id:int,data:InspectorIn,user=Depends(current_admin)):
    ids=sorted(set(data.course_ids))
    if data.type not in ('CURSO','GENERAL') or (data.type=='CURSO' and not ids) or any(course_id not in range(1,14) for course_id in ids): raise HTTPException(400,'Asignación de cursos inválida')
    with connect() as c:
        i=c.execute('SELECT user_id FROM inspectors WHERE id=%s AND active',(inspector_id,)).fetchone()
        if not i: raise HTTPException(404,'Inspector no encontrado')
        c.execute('UPDATE inspectors SET first_names=%s,last_names=%s,email=%s,updated_at=now() WHERE id=%s',(data.first_name,data.last_name,data.email or None,inspector_id))
        if data.password: c.execute('UPDATE app_users SET username=%s,password_hash=%s,updated_at=now() WHERE id=%s',(data.username,password_hash(data.password),i['user_id']))
        else: c.execute('UPDATE app_users SET username=%s,updated_at=now() WHERE id=%s',(data.username,i['user_id']))
        c.execute('UPDATE inspector_assignments SET active=false WHERE inspector_id=%s',(inspector_id,))
        if data.type=='GENERAL': c.execute("INSERT INTO inspector_assignments(inspector_id,scope,course_id) VALUES(%s,'GENERAL',NULL)",(inspector_id,))
        else:
            for course_id in ids: c.execute("INSERT INTO inspector_assignments(inspector_id,scope,course_id) VALUES(%s,'CURSO',%s)",(inspector_id,course_id))
        c.commit()
    return {'id':inspector_id,**data.model_dump(exclude={'password'}),'course_ids':ids}
@app.delete('/api/inspectors/{inspector_id}')
def delete_inspector(inspector_id:int,user=Depends(current_admin)):
    with connect() as c:
        r=c.execute('UPDATE inspectors SET active=false,updated_at=now() WHERE id=%s RETURNING id',(inspector_id,)).fetchone()
        c.execute('UPDATE inspector_assignments SET active=false WHERE inspector_id=%s',(inspector_id,))
        c.execute('UPDATE app_users SET active=false,updated_at=now() WHERE id=(SELECT user_id FROM inspectors WHERE id=%s)',(inspector_id,)); c.commit()
    if not r: raise HTTPException(404,'Inspector no encontrado')
    return {'deleted':True}
@app.get('/api/schedules')
def list_schedules(user=Depends(current_admin)):
    with connect() as c:
        rows=c.execute("""SELECT c.id AS course_id,c.name,
          COALESCE(MIN(s.expected_entry),'07:00:00'::time) AS expected_entry,
          COALESCE(MIN(s.entry_start),'06:00:00'::time) AS entry_start,
          COALESCE(MIN(s.entry_end),'07:30:00'::time) AS entry_end,
          COALESCE(MIN(s.exit_start),'13:00:00'::time) AS exit_start,
          COALESCE(MIN(s.exit_end),'15:00:00'::time) AS exit_end,
          (COUNT(s.weekday) <> 7 OR COUNT(DISTINCT (s.entry_start,s.entry_end,s.exit_start,s.exit_end)) > 1) AS varying_days
          FROM courses c LEFT JOIN course_schedules s ON s.course_id=c.id AND s.active
          WHERE c.active GROUP BY c.id ORDER BY c.id""").fetchall()
    return [dict(r,**{k:str(r[k])[:5] for k in ('expected_entry','entry_start','entry_end','exit_start','exit_end')}) for r in rows]
@app.put('/api/schedules/group/{group}')
def update_schedule_group(group:str,data:GroupScheduleIn,user=Depends(current_admin)):
    groups={'basica-1-7':list(range(1,8)),'basica-8-10':list(range(8,11)),'bachillerato':list(range(11,14))}
    ids=groups.get(group)
    if ids is None: raise HTTPException(404,'Grupo no encontrado')
    if not (data.entry_start < data.entry_end and data.exit_start < data.exit_end): raise HTTPException(400,'La hora inicial debe ser anterior a la hora final')
    with connect() as c:
        courses=c.execute('SELECT id FROM courses WHERE id = ANY(%s) AND active', (ids,)).fetchall()
        if len(courses)!=len(ids): raise HTTPException(409,'No se encontraron todos los cursos del grupo')
        c.execute("""INSERT INTO course_schedules(course_id,weekday,expected_entry,late_after,entry_start,entry_end,exit_start,exit_end)
          SELECT course_id,weekday,'07:00'::time,'07:30'::time,%s,%s,%s,%s FROM unnest(%s::int[]) AS course_id CROSS JOIN generate_series(1,7) AS weekday
          ON CONFLICT(course_id,weekday) DO UPDATE SET entry_start=EXCLUDED.entry_start,entry_end=EXCLUDED.entry_end,exit_start=EXCLUDED.exit_start,exit_end=EXCLUDED.exit_end,active=true""",(data.entry_start,data.entry_end,data.exit_start,data.exit_end,ids))
        c.commit()
    return {'updated_courses':len(ids)}
@app.put('/api/schedules/{course_id}')
def update_schedule(course_id:int,data:ScheduleIn,user=Depends(current_admin)):
    if data.course_id!=course_id: raise HTTPException(400,'Curso inválido')
    if not (data.entry_start < data.entry_end and data.exit_start < data.exit_end): raise HTTPException(400,'Las ventanas de entrada y salida no son válidas')
    with connect() as c:
        for weekday in range(1,8):
            c.execute("""INSERT INTO course_schedules(course_id,weekday,expected_entry,late_after,entry_start,entry_end,exit_start,exit_end)
              VALUES(%s,%s,%s,'07:30',%s,%s,%s,%s) ON CONFLICT(course_id,weekday) DO UPDATE SET expected_entry=EXCLUDED.expected_entry,entry_start=EXCLUDED.entry_start,entry_end=EXCLUDED.entry_end,exit_start=EXCLUDED.exit_start,exit_end=EXCLUDED.exit_end,active=true""",(course_id,weekday,data.expected_entry,data.entry_start,data.entry_end,data.exit_start,data.exit_end))
        c.commit()
    return data.model_dump()
# Agrupa lecturas consecutivas cercanas solo para el panel; no altera eventos originales.
MONITOR_EVENTS_CTE = """WITH ordered AS (
  SELECT e.*, CASE WHEN NULLIF(e.device_id,'') IS NULL THEN 'sin-equipo:' || e.id::text ELSE 'equipo:' || e.device_id END AS grouping_device,
    lag(e.occurred_at) OVER (PARTITION BY e.biometric_id, e.student_id, e.event_type,
      CASE WHEN NULLIF(e.device_id,'') IS NULL THEN 'sin-equipo:' || e.id::text ELSE 'equipo:' || e.device_id END
      ORDER BY e.occurred_at, e.id) AS previous_at
  FROM attendance_events e
  WHERE (e.occurred_at AT TIME ZONE 'America/Guayaquil')::date = %s
), clusters AS (
  SELECT *, sum(CASE WHEN previous_at IS NULL OR occurred_at - previous_at > interval '10 seconds'
    THEN 1 ELSE 0 END) OVER (PARTITION BY biometric_id, student_id, event_type, grouping_device
    ORDER BY occurred_at, id) AS cluster_id FROM ordered
), ranked AS (
  SELECT *, row_number() OVER (PARTITION BY biometric_id, student_id, event_type, grouping_device, cluster_id
    ORDER BY occurred_at, id) AS row_num,
    count(*) OVER (PARTITION BY biometric_id, student_id, event_type, grouping_device, cluster_id) AS readings
  FROM clusters
), grouped_events AS (SELECT * FROM ranked WHERE row_num = 1) """

@app.get('/api/admin/monitoring')
def admin_monitoring(date:str, view:str='events', page:int=1, course_id:int|None=None, parallel_id:int|None=None, search:str='', status:str='', user=Depends(current_admin)):
    from datetime import date as date_type
    try: day=date_type.fromisoformat(date)
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    if view not in ('events','notifications'): raise HTTPException(400,'Vista inválida')
    page=max(1,page); per_page=20; search=search.strip()[:100]
    with connect() as c:
        summary=c.execute(MONITOR_EVENTS_CTE+"""SELECT
          (SELECT COUNT(*) FROM grouped_events) AS events,
          (SELECT COUNT(*) FROM grouped_events WHERE student_id IS NULL) AS unmatched,
          (SELECT COUNT(*) FROM daily_attendance WHERE attendance_date=%s AND first_entry_at IS NOT NULL) AS entries,
          (SELECT COUNT(*) FROM daily_attendance WHERE attendance_date=%s AND last_exit_at IS NOT NULL) AS exits,
          (SELECT COUNT(*) FROM attendance_notifications WHERE attendance_date=%s AND status='SENT' AND last_error IS NULL) AS sent,
          (SELECT COUNT(*) FROM attendance_notifications WHERE attendance_date=%s AND status IN ('PENDING','PROCESSING')) AS pending,
          (SELECT COUNT(*) FROM attendance_notifications WHERE attendance_date=%s AND (status='FAILED' OR last_error IS NOT NULL)) AS errors""",[day]*6).fetchone()
        if view=='events':
            base="""FROM grouped_events e LEFT JOIN students s ON s.id=e.student_id LEFT JOIN courses c ON c.id=s.course_id LEFT JOIN course_parallels p ON p.id=s.parallel_id WHERE (e.occurred_at AT TIME ZONE 'America/Guayaquil')::date=%s"""
            cols="e.id,e.biometric_id,e.event_type,e.occurred_at,e.received_at,e.device_id,e.readings,s.first_names,s.last_names,c.name AS course,p.code AS parallel"
            order='e.occurred_at DESC,e.id DESC'
        else:
            base="""FROM attendance_notifications n JOIN students s ON s.id=n.student_id LEFT JOIN courses c ON c.id=s.course_id LEFT JOIN course_parallels p ON p.id=s.parallel_id WHERE n.attendance_date=%s"""
            cols="n.id,s.biometric_id,n.event_type,n.status,n.attempts,n.sent_at,n.last_error,n.created_at,s.first_names,s.last_names,s.representative_email,c.name AS course,p.code AS parallel"
            order='n.created_at DESC,n.id DESC'
        params=[day]
        if course_id: base+=' AND s.course_id=%s'; params.append(course_id)
        if parallel_id: base+=' AND s.parallel_id=%s'; params.append(parallel_id)
        if search:
            col='e.biometric_id' if view=='events' else 's.biometric_id'
            base+=f" AND ({col} ILIKE %s OR COALESCE(s.first_names,'') ILIKE %s OR COALESCE(s.last_names,'') ILIKE %s)"; params.extend([f'%{search}%']*3)
        if status:
            if view=='events':
                if status!='unmatched': raise HTTPException(400,'Filtro inválido')
                base+=' AND e.student_id IS NULL'
            else:
                conditions={'sent':"n.status='SENT' AND n.last_error IS NULL",'pending':"n.status IN ('PENDING','PROCESSING')",'error':"(n.status='FAILED' OR n.last_error IS NOT NULL)"}
                if status not in conditions: raise HTTPException(400,'Filtro inválido')
                base+=' AND '+conditions[status]
        prefix=MONITOR_EVENTS_CTE if view=='events' else ''
        query_params=([day] if view=='events' else [])+params
        total=c.execute(prefix+'SELECT COUNT(*) AS total '+base,query_params).fetchone()['total']; pages=max(1,(total+per_page-1)//per_page); page=min(page,pages)
        rows=c.execute(prefix+'SELECT '+cols+' '+base+' ORDER BY '+order+' LIMIT %s OFFSET %s',query_params+[per_page,(page-1)*per_page]).fetchall()
    return {'summary':dict(summary),'items':[dict(r) for r in rows],'total':total,'page':page,'pages':pages,'view':view}

@app.get('/api/inspector/courses')
def inspector_courses(user=Depends(current_user)):
    if user.get('role')!='INSPECTOR': raise HTTPException(403,'Se requiere rol inspector')
    with connect() as c:
        rows=c.execute("""SELECT c.id,c.name FROM app_users u JOIN inspectors i ON i.user_id=u.id
          JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active JOIN courses c ON c.id=a.course_id
          WHERE u.username=%s AND i.active ORDER BY c.id""",(user['sub'],)).fetchall()
        general=c.execute("""SELECT 1 FROM app_users u JOIN inspectors i ON i.user_id=u.id JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active AND a.scope='GENERAL' WHERE u.username=%s AND i.active""",(user['sub'],)).fetchone()
        if general: rows=c.execute('SELECT id,name FROM courses WHERE active ORDER BY id').fetchall()
        parallels=c.execute('SELECT id,course_id,code,active FROM course_parallels WHERE active ORDER BY course_id,code').fetchall()
        from zoneinfo import ZoneInfo
        weekday=datetime.now(ZoneInfo('America/Guayaquil')).isoweekday()
        schedules=c.execute('SELECT course_id,entry_end FROM course_schedules WHERE weekday=%s AND active',(weekday,)).fetchall()
    entry_by_course={row['course_id']:str(row['entry_end'])[:5] for row in schedules}
    return [{**dict(row),'entry_end':entry_by_course.get(row['id'],'07:30'),'parallels':[dict(p) for p in parallels if p['course_id']==row['id']]} for row in rows]
@app.get('/api/inspector/attendance/today')
def inspector_attendance_today(date:str|None=None,course_id:int|None=None,parallel_id:int|None=None,status:str='ALL',page:int=1,page_size:int=20,user=Depends(current_user)):
    if user.get('role')!='INSPECTOR': raise HTTPException(403,'Se requiere rol inspector')
    from zoneinfo import ZoneInfo
    try: target=datetime.fromisoformat(date).date() if date else datetime.now(ZoneInfo('America/Guayaquil')).date()
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    status=status.upper()
    if status not in {'ALL','PRESENT','LATE','PENDING'}: raise HTTPException(400,'Estado de asistencia inválido')
    page=max(1,page); page_size=min(max(1,page_size),20); course_clause=''; filters=[]
    if course_id: course_clause=' AND s.course_id=%s'
    if parallel_id: course_clause+=' AND s.parallel_id=%s'
    if course_id: filters.append(course_id)
    if parallel_id: filters.append(parallel_id)
    status_clause={
        'ALL':'',
        'PENDING':' AND d.first_entry_at IS NULL',
        'PRESENT':" AND d.first_entry_at IS NOT NULL AND date_trunc('minute', d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time <= COALESCE(h.entry_end,'07:30')",
        'LATE':" AND d.first_entry_at IS NOT NULL AND date_trunc('minute', d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time > COALESCE(h.entry_end,'07:30')",
    }[status]
    with connect() as c:
        attendance_params=[target,target.isoweekday(),user['sub']]+filters
        total=c.execute(f"""SELECT COUNT(DISTINCT s.id) AS total
          FROM app_users u JOIN inspectors i ON i.user_id=u.id JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
          JOIN students s ON s.active AND (a.scope='GENERAL' OR a.course_id=s.course_id)
          LEFT JOIN daily_attendance d ON d.student_id=s.id AND d.attendance_date=%s
          LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=%s AND h.active
          WHERE u.username=%s{course_clause}{status_clause}""",attendance_params).fetchone()['total']
        metric=c.execute(f"""SELECT
          COUNT(DISTINCT s.id) AS total,
          COUNT(DISTINCT s.id) FILTER (WHERE d.first_entry_at IS NULL) AS pending,
          COUNT(DISTINCT s.id) FILTER (WHERE d.first_entry_at IS NOT NULL AND date_trunc('minute', d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time > COALESCE(h.entry_end,'07:30')) AS late
          FROM app_users u JOIN inspectors i ON i.user_id=u.id JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
          JOIN students s ON s.active AND (a.scope='GENERAL' OR a.course_id=s.course_id)
          LEFT JOIN daily_attendance d ON d.student_id=s.id AND d.attendance_date=%s
          LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=%s AND h.active
          WHERE u.username=%s{course_clause}""",attendance_params).fetchone()
        entry_end=c.execute('SELECT entry_end FROM course_schedules WHERE course_id=%s AND weekday=%s AND active',(course_id,target.isoweekday())).fetchone() if course_id else None
        rows=c.execute(f"""SELECT DISTINCT s.id,s.biometric_id,s.first_names AS first_name,s.last_names AS last_name,s.representative_email,
          s.course_id,c.name AS course,s.parallel_id,p.code AS parallel,d.first_entry_at,d.last_exit_at
          FROM app_users u JOIN inspectors i ON i.user_id=u.id JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
          JOIN students s ON s.active AND (a.scope='GENERAL' OR a.course_id=s.course_id)
          JOIN courses c ON c.id=s.course_id LEFT JOIN course_parallels p ON p.id=s.parallel_id
          LEFT JOIN daily_attendance d ON d.student_id=s.id AND d.attendance_date=%s
          LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=%s AND h.active
          WHERE u.username=%s{course_clause}{status_clause} ORDER BY s.course_id,s.last_names,s.first_names LIMIT %s OFFSET %s""",attendance_params+[page_size,(page-1)*page_size]).fetchall()
    pages=max(1,(total+page_size-1)//page_size)
    return {'items':[dict(r) for r in rows],'total':total,'page':min(page,pages),'page_size':page_size,'pages':pages,'date':target.isoformat(),'entry_end':str(entry_end['entry_end'])[:5] if entry_end else '07:30','status':status,'metrics':dict(metric)}
@app.get('/api/inspector/attendance/late-report')
def inspector_late_report(from_date:str, to_date:str, course_id:int|None=None, parallel_id:int|None=None, page:int=1, user=Depends(current_user)):
    if user.get('role')!='INSPECTOR': raise HTTPException(403,'Se requiere rol inspector')
    from datetime import date
    try: start=date.fromisoformat(from_date); end=date.fromisoformat(to_date)
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    if start>end: raise HTTPException(400,'La fecha inicial debe ser anterior o igual a la final')
    page=max(1,page); page_size=20
    clauses=[]; filters=[]
    if course_id: clauses.append('s.course_id=%s'); filters.append(course_id)
    if parallel_id: clauses.append('s.parallel_id=%s'); filters.append(parallel_id)
    extra=(' AND '+' AND '.join(clauses)) if clauses else ''
    base=f""" FROM students s JOIN courses c ON c.id=s.course_id
      LEFT JOIN course_parallels p ON p.id=s.parallel_id
      JOIN daily_attendance d ON d.student_id=s.id AND d.attendance_date BETWEEN %s AND %s
      LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=EXTRACT(ISODOW FROM d.attendance_date) AND h.active
      WHERE EXISTS (SELECT 1 FROM app_users u JOIN inspectors i ON i.user_id=u.id AND i.active
        JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
        WHERE u.username=%s AND (a.scope='GENERAL' OR a.course_id=s.course_id))
      AND d.first_entry_at IS NOT NULL
      AND date_trunc('minute', d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time > COALESCE(h.entry_end,'07:30'::time){extra}"""
    params=[start,end,user['sub']]+filters
    grouped="SELECT s.id,s.biometric_id,s.first_names,s.last_names,c.name AS course,p.code AS parallel,COUNT(*) AS late_count,MAX(d.attendance_date) AS last_late"+base+" GROUP BY s.id,s.biometric_id,s.first_names,s.last_names,c.name,p.code"
    with connect() as c:
        totals=c.execute('SELECT COUNT(*) AS students, COALESCE(SUM(late_count),0) AS lateness FROM ('+grouped+') report',params).fetchone()
        pages=max(1,(totals['students']+page_size-1)//page_size); page=min(page,pages)
        rows=c.execute(grouped+' ORDER BY late_count DESC,s.last_names,s.first_names,s.id LIMIT %s OFFSET %s',params+[page_size,(page-1)*page_size]).fetchall()
    return {'items':[dict(row) for row in rows],'students':totals['students'],'lateness':totals['lateness'],'page':page,'pages':pages,'page_size':page_size}

@app.get('/api/inspector/attendance/late-report/{student_id}')
def inspector_late_details(student_id:int,from_date:str,to_date:str,course_id:int|None=None,parallel_id:int|None=None,user=Depends(current_user)):
    if user.get('role')!='INSPECTOR': raise HTTPException(403,'Se requiere rol inspector')
    from datetime import date
    try: start=date.fromisoformat(from_date); end=date.fromisoformat(to_date)
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    if start>end: raise HTTPException(400,'La fecha inicial debe ser anterior o igual a la final')
    with connect() as c:
        student=c.execute("""SELECT s.id,s.first_names,s.last_names,c.name AS course,p.code AS parallel FROM students s
          JOIN courses c ON c.id=s.course_id LEFT JOIN course_parallels p ON p.id=s.parallel_id
          WHERE s.id=%s AND (%s::int IS NULL OR s.course_id=%s) AND (%s::bigint IS NULL OR s.parallel_id=%s)
          AND EXISTS (SELECT 1 FROM app_users u JOIN inspectors i ON i.user_id=u.id AND i.active
          JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active
          WHERE u.username=%s AND (a.scope='GENERAL' OR a.course_id=s.course_id))""",(student_id,course_id,course_id,parallel_id,parallel_id,user['sub'])).fetchone()
        if not student: raise HTTPException(404,'Estudiante no encontrado o sin acceso')
        rows=c.execute("""SELECT d.attendance_date,d.first_entry_at,COALESCE(h.entry_end,'07:30'::time) AS entry_end
          FROM daily_attendance d JOIN students s ON s.id=d.student_id
          LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=EXTRACT(ISODOW FROM d.attendance_date) AND h.active
          WHERE d.student_id=%s AND d.attendance_date BETWEEN %s AND %s AND d.first_entry_at IS NOT NULL
          AND date_trunc('minute',d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time > COALESCE(h.entry_end,'07:30'::time)
          ORDER BY d.attendance_date DESC,d.first_entry_at DESC""",(student_id,start,end)).fetchall()
    return {'student':dict(student),'items':[dict(r) for r in rows]}

@app.get('/api/inspector/attendance/export')
def export_inspector_attendance(date:str|None=None,from_date:str|None=None,to_date:str|None=None,course_id:int|None=None,parallel_id:int|None=None,user=Depends(current_user)):
    if user.get('role')!='INSPECTOR': raise HTTPException(403,'Se requiere rol inspector')
    from zoneinfo import ZoneInfo
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    quito=ZoneInfo('America/Guayaquil')
    try: target=datetime.fromisoformat(date).date() if date else datetime.now(quito).date()
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    from datetime import date as date_type
    if bool(from_date)!=bool(to_date) or (date and from_date): raise HTTPException(400,'Indique una fecha o un rango completo')
    try: start=date_type.fromisoformat(from_date) if from_date else target; end=date_type.fromisoformat(to_date) if to_date else target
    except ValueError as e: raise HTTPException(400,'Fecha inválida') from e
    if start>end: raise HTTPException(400,'La fecha inicial debe ser anterior o igual a la final')
    if parallel_id and not course_id: raise HTTPException(400,'Seleccione un curso para filtrar por paralelo')
    with connect() as c:
        courses=c.execute("""SELECT c.id,c.name,COALESCE(h.entry_end,'07:30'::time) AS entry_end FROM courses c
          LEFT JOIN course_schedules h ON h.course_id=c.id AND h.weekday=%s AND h.active
          WHERE (%s OR c.active) AND EXISTS (SELECT 1 FROM app_users u JOIN inspectors i ON i.user_id=u.id AND i.active
            JOIN inspector_assignments a ON a.inspector_id=i.id AND a.active WHERE u.username=%s AND (a.scope='GENERAL' OR a.course_id=c.id)) ORDER BY c.id""",(target.isoweekday(),bool(from_date),user['sub'])).fetchall()
        if not courses: raise HTTPException(403,'No tiene cursos asignados')
        if course_id:
            courses=[course for course in courses if course['id']==course_id]
            if not courses: raise HTTPException(403,'No tiene acceso a este curso')
        if parallel_id and not c.execute('SELECT 1 FROM course_parallels WHERE id=%s AND course_id=%s',(parallel_id,course_id)).fetchone(): raise HTTPException(404,'Paralelo no encontrado para este curso')
        rows=c.execute("""SELECT s.course_id,s.first_names,s.last_names,p.code AS parallel,d.first_entry_at,d.last_exit_at,d.attendance_date,COALESCE(h.entry_end,'07:30'::time) AS entry_end
          FROM students s LEFT JOIN course_parallels p ON p.id=s.parallel_id
          JOIN daily_attendance d ON d.student_id=s.id AND d.attendance_date BETWEEN %s AND %s
          LEFT JOIN course_schedules h ON h.course_id=s.course_id AND h.weekday=EXTRACT(ISODOW FROM d.attendance_date) AND h.active
          WHERE (%s OR s.active) AND d.first_entry_at IS NOT NULL AND s.course_id=ANY(%s) AND (%s::bigint IS NULL OR s.parallel_id=%s)
          AND (%s OR date_trunc('minute',d.first_entry_at AT TIME ZONE 'America/Guayaquil')::time > COALESCE(h.entry_end,'07:30'::time))
          ORDER BY s.course_id,p.code NULLS LAST,s.last_names,s.first_names,s.id,d.attendance_date""",(start,end,bool(from_date),[course['id'] for course in courses],parallel_id,parallel_id,not bool(from_date))).fetchall()
    course_names={course['id']:course['name'] for course in courses}
    def safe_cell(value):
        value=str(value or '')
        return "'"+value if value.lstrip().startswith(('=','+','-','@')) else value
    book=Workbook()
    sheet=book.active
    sheet.title='Atrasos' if from_date else 'Asistencia'
    last_column='E' if from_date else 'G'
    sheet.merge_cells(f'A1:{last_column}1'); sheet['A1']='Atrasos' if from_date else 'Asistencia'; sheet['A1'].font=Font(name='Arial',size=14,bold=True,color='FFFFFF'); sheet['A1'].fill=PatternFill('solid',fgColor='123746'); sheet['A1'].alignment=Alignment(horizontal='center')
    sheet.merge_cells(f'A2:{last_column}2'); sheet['A2']=f"{'Atrasos' if from_date else 'Asistencia'} del {start.strftime('%d/%m/%Y')}"+(f" al {end.strftime('%d/%m/%Y')}" if from_date else '')+' · Hora de Quito'; sheet['A2'].font=Font(name='Arial',size=10,italic=True,color='52616B')
    headers=['Curso','Paralelo','Estudiante','Fecha','Ingreso']+([] if from_date else ['Salida','Estado'])
    for col,value in enumerate(headers,1):
        cell=sheet.cell(4,col,value); cell.font=Font(name='Arial',bold=True,color='FFFFFF'); cell.fill=PatternFill('solid',fgColor='1F5A86')
    for index,student in enumerate(rows,5):
        values=[safe_cell(course_names[student['course_id']]),safe_cell(student['parallel'] or 'Sin paralelo'),safe_cell(f"{student['last_names']} {student['first_names']}"),student['attendance_date'].strftime('%d/%m/%Y'),student['first_entry_at'].astimezone(quito).strftime('%H:%M')]
        if not from_date:
            exit_time=student['last_exit_at'].astimezone(quito).strftime('%H:%M') if student['last_exit_at'] else '—'
            entry_time=student['first_entry_at'].astimezone(quito).strftime('%H:%M')
            values.extend([exit_time,'Atrasado' if entry_time>str(student['entry_end'])[:5] else 'A tiempo'])
        for col,value in enumerate(values,1): sheet.cell(index,col,value).alignment=Alignment(vertical='center')
    if not rows: sheet.cell(5,1,'Sin atrasos registrados' if from_date else 'Sin ingresos registrados')
    for col,width in enumerate((22,16,48,16,16,16,16),1): sheet.column_dimensions[get_column_letter(col)].width=width
    sheet.freeze_panes='A5'; sheet.auto_filter.ref=f'A4:{last_column}{max(4,len(rows)+4)}'
    content=BytesIO(); book.save(content); content.seek(0)
    return StreamingResponse(content,media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':f'attachment; filename="{'atrasos' if from_date else 'asistencia'}-{start.isoformat()}-{end.isoformat()}.xlsx"'})
@app.get('/api/attendance/summary')
def attendance_summary(course_id:int|None=None,from_date:str|None=None,to_date:str|None=None,user=Depends(current_admin)):
    clauses=['s.active']; where_params=[]; join_params=[]
    if course_id: clauses.append('s.course_id=%s'); where_params.append(course_id)
    date_clause=''
    if from_date: date_clause+=' AND d.attendance_date >= %s'; join_params.append(from_date)
    if to_date: date_clause+=' AND d.attendance_date <= %s'; join_params.append(to_date)
    with connect() as c:
        rows=c.execute(f'''SELECT s.id,s.biometric_id,s.first_names AS first_name,s.last_names AS last_name,s.course_id,d.attendance_date,d.first_entry_at,d.last_exit_at FROM students s LEFT JOIN daily_attendance d ON d.student_id=s.id{date_clause} WHERE {' AND '.join(clauses)} ORDER BY s.last_names,s.first_names,d.attendance_date''',join_params+where_params).fetchall()
    return [dict(r) for r in rows]
@app.post('/api/attendance/events',status_code=201)
def create_attendance_event(payload:dict,user=Depends(attendance_writer)):
    biometric_id=str(payload.get('biometric_id','')).strip(); occurred_at=payload.get('occurred_at'); event_type=payload.get('event_type','UNKNOWN')
    if not biometric_id or not occurred_at: raise HTTPException(400,'biometric_id y occurred_at son obligatorios')
    if event_type not in ('ENTRY','EXIT','UNKNOWN'): raise HTTPException(400,'event_type inválido')
    try:
        from zoneinfo import ZoneInfo
        local_dt=datetime.fromisoformat(str(occurred_at).replace('Z','+00:00'))
        local_dt=local_dt.replace(tzinfo=ZoneInfo('America/Guayaquil')) if local_dt.tzinfo is None else local_dt.astimezone(ZoneInfo('America/Guayaquil'))
    except ValueError as e: raise HTTPException(400,'occurred_at debe ser una fecha ISO-8601 válida') from e
    with connect() as c:
        s=c.execute('SELECT id,course_id FROM students WHERE biometric_id=%s AND active',(biometric_id,)).fetchone()
        day=local_dt.date()
        # El horario del curso determina el tipo; el dato recibido queda en raw_payload.
        classified='UNKNOWN'
        if s:
            schedule=c.execute('SELECT entry_start,entry_end,exit_start,exit_end FROM course_schedules WHERE course_id=%s AND weekday=%s AND active',(s['course_id'],local_dt.isoweekday())).fetchone()
            if schedule:
                entry_start=schedule['entry_start']
                entry_end=(datetime.combine(day,schedule['entry_end'])+timedelta(hours=1)).time()
                exit_start,exit_end=schedule['exit_start'],schedule['exit_end']
            else:
                entry_start,entry_end=datetime.strptime('06:00','%H:%M').time(),datetime.strptime('08:30','%H:%M').time()
                exit_start,exit_end=datetime.strptime('13:00','%H:%M').time(),datetime.strptime('15:00','%H:%M').time()
            local_time=local_dt.time()
            is_entry=entry_start <= local_time <= entry_end
            is_exit=exit_start <= local_time <= exit_end
            if is_entry != is_exit:
                classified='ENTRY' if is_entry else 'EXIT'
        raw=c.execute('''INSERT INTO attendance_events(student_id,biometric_id,event_type,occurred_at,device_id,source_event_id,raw_payload)
          VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (device_id,source_event_id) DO NOTHING RETURNING id''',
          (s['id'] if s else None,biometric_id,classified,occurred_at,payload.get('device_id'),payload.get('source_event_id'),json.dumps(payload))).fetchone()
        canonical=False; notification_queued=False
        if s and raw and classified in ('ENTRY','EXIT'):
            daily=c.execute('SELECT first_entry_at,last_exit_at FROM daily_attendance WHERE attendance_date=%s AND student_id=%s FOR UPDATE',(day,s['id'])).fetchone()
            canonical=daily is None or (daily['first_entry_at'] is None if classified=='ENTRY' else daily['last_exit_at'] is None)
            if classified=='ENTRY':
                c.execute("""INSERT INTO daily_attendance(attendance_date,student_id,first_entry_at)
                  VALUES(%s,%s,%s) ON CONFLICT (attendance_date,student_id) DO UPDATE SET
                    first_entry_at=COALESCE(daily_attendance.first_entry_at,EXCLUDED.first_entry_at),
                    calculated_at=now()""",(day,s['id'],occurred_at))
            else:
                c.execute("""INSERT INTO daily_attendance(attendance_date,student_id,last_exit_at)
                  VALUES(%s,%s,%s) ON CONFLICT (attendance_date,student_id) DO UPDATE SET
                    last_exit_at=COALESCE(daily_attendance.last_exit_at,EXCLUDED.last_exit_at), calculated_at=now()""",(day,s['id'],occurred_at))
            if canonical:
                queued=c.execute("""INSERT INTO attendance_notifications(attendance_date,student_id,event_type)
                  VALUES(%s,%s,%s) ON CONFLICT (attendance_date,student_id,event_type) DO NOTHING RETURNING id""",(day,s['id'],classified)).fetchone()
                notification_queued=queued is not None
        c.commit()
    return {'id':raw['id'] if raw else None,'accepted':True,'raw_recorded':raw is not None,'canonical_marking':canonical,'notification_queued':notification_queued}

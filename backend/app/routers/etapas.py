from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
try:
    from ..database import get_db
    from .. import models, schemas
except ImportError:
    from database import get_db
    import models, schemas
from .auth import obter_usuario_atual, requer_permissao
import datetime
import json

router = APIRouter(prefix="/api/etapas", tags=["Etapas"], dependencies=[Depends(obter_usuario_atual)])

# Configuração Modular: Lapidação Ativa por padrão, com persistência no banco
SPACES_ALMOXARIFADO = [
    f"ALM-A{i:02d}" for i in range(1, 13)
] + [
    f"ALM-B{i:02d}" for i in range(1, 13)
]

def obter_lapidacao_ativa(db: Session) -> bool:
    try:
        cfg = db.query(models.Configuracao).filter(models.Configuracao.chave == "lapidacao_ativa").first()
        if cfg:
            return cfg.valor.lower() in ("true", "1", "t", "sim")
    except Exception:
        pass
    return True

def definir_lapidacao_ativa(db: Session, ativa: bool):
    try:
        cfg = db.query(models.Configuracao).filter(models.Configuracao.chave == "lapidacao_ativa").first()
        if not cfg:
            cfg = models.Configuracao(chave="lapidacao_ativa", valor=str(ativa).lower())
            db.add(cfg)
        else:
            cfg.valor = str(ativa).lower()
        db.commit()
    except Exception:
        db.rollback()

@router.get("/config", response_model=Dict[str, bool])
def obter_configuracao(db: Session = Depends(get_db)):
    return {"lapidacao_ativa": obter_lapidacao_ativa(db)}

@router.post("/config", response_model=Dict[str, bool], dependencies=[Depends(requer_permissao("configuracoes"))])
def atualizar_configuracao(config: Dict[str, bool], db: Session = Depends(get_db)):
    if "lapidacao_ativa" in config:
        definir_lapidacao_ativa(db, bool(config["lapidacao_ativa"]))
    return {"lapidacao_ativa": obter_lapidacao_ativa(db)}


def construir_e_salvar_relatorio(db: Session, cabecote: models.Cabecote) -> Dict[str, Any]:
    """
    Monta o relatório técnico individual completo do cabeçote, salva no banco de dados
    do produto (relatorio_json) e retorna o dicionário estruturado para visualização/impressão PDF.
    """
    lote = cabecote.lote
    qual_fotos = []
    if cabecote.qualidade_fotos_json:
        try:
            qual_fotos = json.loads(cabecote.qualidade_fotos_json)
        except Exception:
            qual_fotos = [cabecote.qualidade_fotos_json]

    desgaste_face = None
    if cabecote.face_altura_entrada is not None and cabecote.face_altura_saida is not None:
        desgaste_face = round(cabecote.face_altura_entrada - cabecote.face_altura_saida, 3)

    relatorio = {
        "cabecote_id": cabecote.id,
        "numero_serie": cabecote.numero_serie,
        "numero_serie_interno": cabecote.numero_serie_interno,
        "numero_identificacao_peca": cabecote.numero_identificacao_peca,
        "status_etapa": cabecote.status_etapa,
        "data_emissao": datetime.datetime.utcnow().strftime("%d/%m/%Y %H:%M:%S"),
        "lote": {
            "id": lote.id if lote else None,
            "codigo_lote": lote.codigo_lote if lote else "N/A",
            "cliente_nome": lote.cliente_nome if lote else "N/A",
            "nf_remessa": lote.nf_remessa if lote else "N/A",
            "nf_retorno": lote.nf_retorno if lote else None,
            "veiculo": lote.veiculo if lote else None,
            "motorista": lote.motorista if lote else None,
            "expedicao_foto_url": lote.expedicao_foto_url if lote else None,
            "data_entrada": lote.data_entrada.strftime("%d/%m/%Y %H:%M") if (lote and lote.data_entrada) else None,
            "data_saida": lote.data_saida.strftime("%d/%m/%Y %H:%M") if (lote and lote.data_saida) else None,
        },
        "etapas": {
            "lavagem": {
                "concluida": bool(cabecote.lavagem_concluida),
                "checkbox": bool(cabecote.lavagem_checkbox),
                "foto_url": cabecote.lavagem_foto_url,
                "operador": cabecote.lavagem_operador,
                "data": cabecote.lavagem_data.strftime("%d/%m/%Y %H:%M") if cabecote.lavagem_data else None
            },
            "jateamento": {
                "concluido": bool(cabecote.jateamento_concluido),
                "checkbox": bool(cabecote.jateamento_checkbox),
                "foto_url": cabecote.jateamento_foto_url,
                "operador": cabecote.jateamento_operador,
                "data": cabecote.jateamento_data.strftime("%d/%m/%Y %H:%M") if cabecote.jateamento_data else None
            },
            "estanqueidade": {
                "concluida": bool(cabecote.estanqueidade_concluida),
                "checkbox": bool(cabecote.estanqueidade_checkbox),
                "pressao_aplicada": cabecote.estanqueidade_pressao,
                "foto_url": cabecote.estanqueidade_foto_url,
                "operador": cabecote.estanqueidade_operador,
                "data": cabecote.estanqueidade_data.strftime("%d/%m/%Y %H:%M") if cabecote.estanqueidade_data else None
            },
            "faceamento": {
                "concluido": bool(cabecote.face_concluido),
                "medida_inicial": cabecote.face_altura_entrada,
                "medida_final": cabecote.face_altura_saida,
                "desbaste_mm": desgaste_face,
                "plana": bool(cabecote.face_plana),
                "condenado": bool(cabecote.face_condenado),
                "operador": cabecote.face_operador,
                "data": cabecote.face_data.strftime("%d/%m/%Y %H:%M") if cabecote.face_data else None
            },
            "lapidacao": {
                "concluida": bool(cabecote.lapidacao_concluida),
                "confirmacao_vacuo": cabecote.lapidacao_confirmacao_vacuo,
                "tentativas_reprovadas": cabecote.lapidacao_tentativas_reprovadas or 0,
                "status_retrabalho": cabecote.lapidacao_status_retrabalho,
                "trocou_valvula": bool(cabecote.lapidacao_trocou_valvula),
                "trocou_sede": bool(cabecote.lapidacao_trocou_sede),
                "condenado": bool(cabecote.lapidacao_condenado),
                "cota_e_exaustao": cabecote.lapidacao_cota_e_exaustao,
                "cota_e_admissao": cabecote.lapidacao_cota_e_admissao,
                "cota_d_guia_exaustao": cabecote.lapidacao_cota_d_guia_exaustao,
                "cota_d_valvula_exaustao": cabecote.lapidacao_cota_d_valvula_exaustao,
                "cota_d_folga_exaustao": cabecote.lapidacao_cota_d_folga_exaustao,
                "cota_d_guia_admissao": cabecote.lapidacao_cota_d_guia_admissao,
                "cota_d_valvula_admissao": cabecote.lapidacao_cota_d_valvula_admissao,
                "cota_d_folga_admissao": cabecote.lapidacao_cota_d_folga_admissao,
                "operador": cabecote.lapidacao_operador,
                "data": cabecote.lapidacao_data.strftime("%d/%m/%Y %H:%M") if cabecote.lapidacao_data else None
            },
            "montagem": {
                "concluida": bool(cabecote.montagem_concluida),
                "valvula_exaustao": bool(cabecote.montagem_valvula_exaustao),
                "valvula_admissao": bool(cabecote.montagem_valvula_admissao),
                "sede_exaustao": bool(cabecote.montagem_sede_exaustao),
                "sede_admissao": bool(cabecote.montagem_sede_admissao),
                "guia_exaustao": bool(cabecote.montagem_guia_exaustao),
                "guia_admissao": bool(cabecote.montagem_guia_admissao),
                "cota_c_exaustao": cabecote.montagem_cota_c_exaustao,
                "cota_c_admissao": cabecote.montagem_cota_c_admissao,
                "operador": cabecote.montagem_operador,
                "data": cabecote.montagem_data.strftime("%d/%m/%Y %H:%M") if cabecote.montagem_data else None
            },
            "qualidade": {
                "aprovada": cabecote.qualidade_aprovada,
                "altura_cilindro": cabecote.qualidade_altura_cilindro,
                "fotos": qual_fotos,
                "observacoes": cabecote.qualidade_observacoes,
                "tecnico": cabecote.qualidade_tecnico,
                "data": cabecote.qualidade_data.strftime("%d/%m/%Y %H:%M") if cabecote.qualidade_data else None
            },
            "pintura": {
                "concluida": bool(cabecote.pintura_concluida),
                "passa": cabecote.pintura_passa,
                "foto_url": cabecote.pintura_foto_url,
                "operador": cabecote.pintura_operador,
                "data": cabecote.pintura_data.strftime("%d/%m/%Y %H:%M") if cabecote.pintura_data else None
            }
        }
    }

    cabecote.relatorio_gerado = True
    if not cabecote.relatorio_data:
        cabecote.relatorio_data = datetime.datetime.utcnow()
    cabecote.relatorio_json = json.dumps(relatorio, ensure_ascii=False)
    db.commit()
    return relatorio


def obter_proxima_etapa(cabecote: models.Cabecote, etapa_atual: str, db: Session = None) -> str:
    """
    Determina a próxima etapa do fluxo de cabeçotes:
    LAVAGEM -> JATEAMENTO -> ESTANQUEIDADE -> FACEAMENTO -> LAPIDACAO -> MONTAGEM -> QUALIDADE -> PINTURA -> PRONTO
    """
    lap_ativa = obter_lapidacao_ativa(db) if db else True

    fluxo = ["LAVAGEM"]

    if cabecote.requer_jateamento is not False:
        fluxo.append("JATEAMENTO")

    if cabecote.requer_estanqueidade is not False:
        fluxo.append("ESTANQUEIDADE")

    if cabecote.requer_faceamento:
        fluxo.append("FACEAMENTO")

    if cabecote.requer_lapidacao and lap_ativa:
        fluxo.append("LAPIDACAO")

    if cabecote.requer_montagem:
        fluxo.append("MONTAGEM")
        fluxo.append("QUALIDADE")

    if cabecote.requer_pintura:
        fluxo.append("PINTURA")

    fluxo.append("PRONTO")

    try:
        idx = fluxo.index(etapa_atual)
        if idx + 1 < len(fluxo):
            return fluxo[idx + 1]
    except ValueError:
        pass

    return "PRONTO"


def alocar_proximo_pallet_livre(db: Session) -> Optional[str]:
    ocupados = {
        row[0]
        for row in db.query(models.Lote.pallet_almoxarifado_final)
        .filter(models.Lote.pallet_almoxarifado_final.isnot(None), models.Lote.status != "EXPEDIDO")
        .all()
    }
    for space in SPACES_ALMOXARIFADO:
        if space not in ocupados:
            return space
    return None


def verificar_fechamento_lote(db: Session, lote_id: int):
    """
    Verifica se todas as peças do lote foram concluídas (PRONTO ou CONDENADO).
    Se sim, atualiza o status do lote para CONCLUIDO e auto-aloca pallet no almoxarifado.
    """
    lote = db.query(models.Lote).filter(models.Lote.id == lote_id).first()
    if not lote:
        return

    todas_resolvidas = True
    for cab in lote.cabecotes:
        if cab.status_etapa not in ["PRONTO", "CONDENADO"]:
            todas_resolvidas = False
            break

    if todas_resolvidas and lote.status == "EM_PROCESSO":
        lote.status = "CONCLUIDO"
        if not lote.pallet_almoxarifado_final:
            pallet_alocado = alocar_proximo_pallet_livre(db)
            if pallet_alocado:
                lote.pallet_almoxarifado_final = pallet_alocado

        pallet_info = f" Alocado no pallet {lote.pallet_almoxarifado_final}." if lote.pallet_almoxarifado_final else ""
        mov = models.Movimentacao(
            lote_id=lote.id,
            estagio_origem="OFICINA",
            estagio_destino="EXPEDICAO",
            descricao=f"Todos os cabeçotes do lote foram finalizados (Prontos/Condenados). Lote liberado para Expedição.{pallet_info}"
        )
        db.add(mov)
        db.commit()


# 1. Concluir Lavagem (Foto + Checkbox)
@router.post("/lavagem/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("lavagem"))])
def registrar_lavagem(cabecote_id: int, input_data: schemas.LavagemInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa not in ["LAVAGEM", "LIMPEZA"]:
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Lavagem.")

    if not input_data.checkbox:
        raise HTTPException(status_code=400, detail="Marque o checkbox de confirmação da Lavagem.")

    cabecote.lavagem_concluida = True
    cabecote.lavagem_checkbox = input_data.checkbox
    cabecote.lavagem_foto_url = input_data.foto_url
    cabecote.lavagem_data = datetime.datetime.utcnow()
    cabecote.lavagem_operador = input_data.operador
    cabecote.limpeza_concluida = True
    cabecote.limpeza_data = cabecote.lavagem_data
    cabecote.limpeza_operador = input_data.operador

    prox = obter_proxima_etapa(cabecote, "LAVAGEM")
    cabecote.status_etapa = prox

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="LAVAGEM",
        estagio_destino=prox,
        operador=input_data.operador,
        descricao="Lavagem química/desengraxante concluída com foto e confirmação."
    )
    db.add(mov)
    db.commit()
    if prox == "PRONTO":
        verificar_fechamento_lote(db, cabecote.lote_id)
    db.refresh(cabecote)
    return cabecote


# 2. Concluir Jateamento (Foto + Checkbox)
@router.post("/jateamento/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("jateamento"))])
def registrar_jateamento(cabecote_id: int, input_data: schemas.JateamentoInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "JATEAMENTO":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Jateamento.")

    if not input_data.checkbox:
        raise HTTPException(status_code=400, detail="Marque o checkbox de confirmação do Jateamento.")

    cabecote.jateamento_concluido = True
    cabecote.jateamento_checkbox = input_data.checkbox
    cabecote.jateamento_foto_url = input_data.foto_url
    cabecote.jateamento_data = datetime.datetime.utcnow()
    cabecote.jateamento_operador = input_data.operador

    prox = obter_proxima_etapa(cabecote, "JATEAMENTO")
    cabecote.status_etapa = prox

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="JATEAMENTO",
        estagio_destino=prox,
        operador=input_data.operador,
        descricao="Jateamento abrasivo concluído com registro fotográfico e checkbox."
    )
    db.add(mov)
    db.commit()
    if prox == "PRONTO":
        verificar_fechamento_lote(db, cabecote.lote_id)
    db.refresh(cabecote)
    return cabecote


# 3. Concluir Estanqueidade (Foto + Checkbox + Pressão Aplicada)
@router.post("/estanqueidade/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("estanqueidade"))])
def registrar_estanqueidade(cabecote_id: int, input_data: schemas.EstanqueidadeInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "ESTANQUEIDADE":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Estanqueidade.")

    if not input_data.checkbox:
        raise HTTPException(status_code=400, detail="Marque o checkbox de confirmação da Estanqueidade.")

    cabecote.estanqueidade_concluida = True
    cabecote.estanqueidade_checkbox = input_data.checkbox
    cabecote.estanqueidade_foto_url = input_data.foto_url
    cabecote.estanqueidade_pressao = input_data.pressao_aplicada
    cabecote.estanqueidade_data = datetime.datetime.utcnow()
    cabecote.estanqueidade_operador = input_data.operador

    if not input_data.aprovada:
        cabecote.status_etapa = "CONDENADO"
        prox = "CONDENADO"
        lote_atual = db.query(models.Lote).filter(models.Lote.id == cabecote.lote_id).first()
        cliente = lote_atual.cliente_nome if lote_atual else "Desconhecido"
        msg_mov = f"Cabeçote CONDENADO na Estanqueidade (Vazamento/Trinca sob {input_data.pressao_aplicada} bar/PSI). Reposição solicitada ao cliente {cliente}."
    else:
        prox = obter_proxima_etapa(cabecote, "ESTANQUEIDADE", db)
        cabecote.status_etapa = prox
        msg_mov = f"Teste de Estanqueidade aprovado. Pressão aplicada: {input_data.pressao_aplicada} bar/PSI."

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="ESTANQUEIDADE",
        estagio_destino=prox,
        operador=input_data.operador,
        descricao=msg_mov
    )
    db.add(mov)
    db.commit()
    if prox in ["PRONTO", "CONDENADO"]:
        verificar_fechamento_lote(db, cabecote.lote_id)
    db.refresh(cabecote)
    return cabecote


# 4. Registrar Faceamento (Medida Inicial e Medida Final)
@router.post("/faceamento/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("faceamento"))])
def registrar_faceamento(cabecote_id: int, input_data: schemas.FaceamentoInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "FACEAMENTO":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Faceamento.")

    cabecote.face_concluido = True
    cabecote.face_altura_entrada = input_data.altura_entrada
    cabecote.face_altura_saida = input_data.altura_saida
    cabecote.face_plana = input_data.plana
    cabecote.face_condenado = input_data.condenado
    cabecote.face_data = datetime.datetime.utcnow()
    cabecote.face_operador = input_data.operador

    if input_data.condenado:
        cabecote.status_etapa = "CONDENADO"
        destino = "CONDENADO"
        lote_atual = db.query(models.Lote).filter(models.Lote.id == cabecote.lote_id).first()
        cliente = lote_atual.cliente_nome if lote_atual else "Desconhecido"
        msg_mov = f"Cabeçote CONDENADO no Faceamento (Medida Inicial: {input_data.altura_entrada}mm, Final: {input_data.altura_saida}mm). Solicitar reposição ao cliente {cliente}."
    else:
        destino = obter_proxima_etapa(cabecote, "FACEAMENTO")
        cabecote.status_etapa = destino
        desgaste = input_data.altura_entrada - input_data.altura_saida
        msg_mov = f"Faceamento concluído. Medida Inicial: {input_data.altura_entrada}mm | Medida Final: {input_data.altura_saida}mm (Desbaste: {desgaste:.3f}mm)."

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="FACEAMENTO",
        estagio_destino=destino,
        operador=input_data.operador,
        descricao=msg_mov
    )
    db.add(mov)
    db.commit()

    if destino in ["CONDENADO", "PRONTO"]:
        verificar_fechamento_lote(db, cabecote.lote_id)

    db.refresh(cabecote)
    return cabecote


COTA_E_MAX_EXAUSTAO = 54.08
COTA_E_MAX_ADMISSAO = 58.07


# 5. Registrar Lapidação (Confirmação do Vácuo: APR / REP + Cota E + Cota D + Retrabalho/Condenação)
@router.post("/lapidacao/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("lapidacao"))])
def registrar_lapidacao(cabecote_id: int, input_data: schemas.LapidacaoInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "LAPIDACAO":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Lapidação.")

    vacuo = input_data.confirmacao_vacuo.upper().strip()
    if vacuo not in ["APR", "REP"]:
        raise HTTPException(status_code=400, detail="Confirmação do vácuo deve ser 'APR' (Aprovado) ou 'REP' (Reprovado).")

    condenado = bool(input_data.condenado)

    # Validar Cota D (se preenchida para algum lado, guia deve ser >= válvula)
    folga_exaustao = None
    if input_data.cota_d_guia_exaustao is not None and input_data.cota_d_valvula_exaustao is not None:
        if input_data.cota_d_guia_exaustao < input_data.cota_d_valvula_exaustao:
            raise HTTPException(
                status_code=400,
                detail="Cota D (Exaustão) inválida: o diâmetro do guia deve ser maior ou igual ao diâmetro da válvula."
            )
        folga_exaustao = round(input_data.cota_d_guia_exaustao - input_data.cota_d_valvula_exaustao, 4)

    folga_admissao = None
    if input_data.cota_d_guia_admissao is not None and input_data.cota_d_valvula_admissao is not None:
        if input_data.cota_d_guia_admissao < input_data.cota_d_valvula_admissao:
            raise HTTPException(
                status_code=400,
                detail="Cota D (Admissão) inválida: o diâmetro do guia deve ser maior ou igual ao diâmetro da válvula."
            )
        folga_admissao = round(input_data.cota_d_guia_admissao - input_data.cota_d_valvula_admissao, 4)

    # Para aprovação (APR sem condenação), Cota E e Cota D são obrigatórias e Cota E deve respeitar limites máximos
    if not condenado and vacuo == "APR":
        if input_data.cota_e_exaustao is None or input_data.cota_e_admissao is None:
            raise HTTPException(
                status_code=400,
                detail="Para aprovar a Lapidação, informe a Cota E (Alojamento Sede) de Exaustão e Admissão."
            )

        fora_interferencia = []
        if input_data.cota_e_exaustao > COTA_E_MAX_EXAUSTAO:
            fora_interferencia.append(f"Exaustão ({input_data.cota_e_exaustao:.2f} mm > máx. 54,08 mm)")
        if input_data.cota_e_admissao > COTA_E_MAX_ADMISSAO:
            fora_interferencia.append(f"Admissão ({input_data.cota_e_admissao:.2f} mm > máx. 58,07 mm)")
        if fora_interferencia:
            raise HTTPException(
                status_code=400,
                detail=f"Cota E fora de interferência ({', '.join(fora_interferencia)}). Não é permitido aprovar (APR) — reprove ou condene a peça."
            )

        if (
            input_data.cota_d_guia_exaustao is None
            or input_data.cota_d_valvula_exaustao is None
            or input_data.cota_d_guia_admissao is None
            or input_data.cota_d_valvula_admissao is None
        ):
            raise HTTPException(
                status_code=400,
                detail="Para aprovar a Lapidação, informe os diâmetros de Guia e Válvula (Exaustão e Admissão) para cálculo da Cota D."
            )

    # Persistir medições informadas
    if input_data.cota_e_exaustao is not None:
        cabecote.lapidacao_cota_e_exaustao = input_data.cota_e_exaustao
    if input_data.cota_e_admissao is not None:
        cabecote.lapidacao_cota_e_admissao = input_data.cota_e_admissao
    if input_data.cota_d_guia_exaustao is not None:
        cabecote.lapidacao_cota_d_guia_exaustao = input_data.cota_d_guia_exaustao
    if input_data.cota_d_valvula_exaustao is not None:
        cabecote.lapidacao_cota_d_valvula_exaustao = input_data.cota_d_valvula_exaustao
    if folga_exaustao is not None:
        cabecote.lapidacao_cota_d_folga_exaustao = folga_exaustao
    if input_data.cota_d_guia_admissao is not None:
        cabecote.lapidacao_cota_d_guia_admissao = input_data.cota_d_guia_admissao
    if input_data.cota_d_valvula_admissao is not None:
        cabecote.lapidacao_cota_d_valvula_admissao = input_data.cota_d_valvula_admissao
    if folga_admissao is not None:
        cabecote.lapidacao_cota_d_folga_admissao = folga_admissao

    cabecote.lapidacao_confirmacao_vacuo = "REP" if condenado else vacuo
    cabecote.lapidacao_condenado = condenado
    cabecote.lapidacao_data = datetime.datetime.utcnow()
    cabecote.lapidacao_operador = input_data.operador

    if input_data.trocou_valvula:
        cabecote.lapidacao_trocou_valvula = True
    if input_data.trocou_sede:
        cabecote.lapidacao_trocou_sede = True

    detalhes_medidas = []
    if cabecote.lapidacao_cota_e_exaustao is not None or cabecote.lapidacao_cota_e_admissao is not None:
        ex_txt = f"{cabecote.lapidacao_cota_e_exaustao:.2f} mm" if cabecote.lapidacao_cota_e_exaustao is not None else "—"
        ad_txt = f"{cabecote.lapidacao_cota_e_admissao:.2f} mm" if cabecote.lapidacao_cota_e_admissao is not None else "—"
        detalhes_medidas.append(f"Cota E: Ex {ex_txt} / Ad {ad_txt}")
    if cabecote.lapidacao_cota_d_folga_exaustao is not None or cabecote.lapidacao_cota_d_folga_admissao is not None:
        fex_txt = f"{cabecote.lapidacao_cota_d_folga_exaustao:.3f} mm" if cabecote.lapidacao_cota_d_folga_exaustao is not None else "—"
        fad_txt = f"{cabecote.lapidacao_cota_d_folga_admissao:.3f} mm" if cabecote.lapidacao_cota_d_folga_admissao is not None else "—"
        detalhes_medidas.append(f"Cota D (Folga): Ex {fex_txt} / Ad {fad_txt}")
    sufixo_medidas = f" | {' | '.join(detalhes_medidas)}" if detalhes_medidas else ""

    if condenado:
        cabecote.lapidacao_concluida = False
        cabecote.lapidacao_status_retrabalho = "CONDENADO"
        cabecote.status_etapa = "CONDENADO"
        prox = "CONDENADO"
        lote_atual = db.query(models.Lote).filter(models.Lote.id == cabecote.lote_id).first()
        cliente = lote_atual.cliente_nome if lote_atual else "Desconhecido"
        msg_mov = f"Cabeçote CONDENADO na Lapidação (Interferência fora de medida / Irrecuperável{sufixo_medidas}). Solicitar reposição ao cliente {cliente}."
    elif vacuo == "APR":
        cabecote.lapidacao_concluida = True
        cabecote.lapidacao_status_retrabalho = "APROVADO"
        prox = obter_proxima_etapa(cabecote, "LAPIDACAO", db)
        cabecote.status_etapa = prox

        detalhes_troca = []
        if cabecote.lapidacao_trocou_valvula:
            detalhes_troca.append("Válvula trocada")
        if cabecote.lapidacao_trocou_sede:
            detalhes_troca.append("Sede trocada")
        complemento = f" ({', '.join(detalhes_troca)})" if detalhes_troca else ""

        msg_mov = f"Lapidação APROVADA no teste de vácuo (APR){complemento}{sufixo_medidas}."
    else:
        # Reprovado no teste de vácuo (REP)
        tentativas = (cabecote.lapidacao_tentativas_reprovadas or 0) + 1
        cabecote.lapidacao_tentativas_reprovadas = tentativas
        cabecote.lapidacao_concluida = False
        prox = "LAPIDACAO" # Permanece na Lapidação para o retrabalho

        if tentativas == 1:
            cabecote.lapidacao_status_retrabalho = "TROCAR_VALVULA"
            msg_mov = f"Teste de Vácuo REPROVADO (1ª vez). Ação obrigatória: TROCAR VÁLVULA e TESTAR novamente{sufixo_medidas}."
        else:
            cabecote.lapidacao_status_retrabalho = "TROCAR_SEDE"
            msg_mov = f"Teste de Vácuo REPROVADO novamente ({tentativas}ª vez após troca de válvula). Ação obrigatória: TROCAR SEDE e realizar novo teste{sufixo_medidas}."

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="LAPIDACAO",
        estagio_destino=prox,
        operador=input_data.operador,
        descricao=msg_mov
    )
    db.add(mov)
    db.commit()
    if prox in ["PRONTO", "CONDENADO"]:
        verificar_fechamento_lote(db, cabecote.lote_id)
    db.refresh(cabecote)
    return cabecote


# 6. Registrar Montagem (Checkboxes: Válvula, Sede, Guia + Cota C Exaustão/Admissão >= 2mm)
@router.post("/montagem/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("montagem"))])
def registrar_montagem(cabecote_id: int, input_data: schemas.MontagemInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "MONTAGEM":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Montagem.")

    if input_data.cota_c_exaustao < 2.0 or input_data.cota_c_admissao < 2.0:
        campos_invalidos = []
        if input_data.cota_c_exaustao < 2.0:
            campos_invalidos.append(f"Exaustão ({input_data.cota_c_exaustao:.2f} mm)")
        if input_data.cota_c_admissao < 2.0:
            campos_invalidos.append(f"Admissão ({input_data.cota_c_admissao:.2f} mm)")
        raise HTTPException(
            status_code=400,
            detail=f"Cota C (Distância do Cabeçote para a Válvula) deve ser de no mínimo 2,00 mm. Valor inválido em: {', '.join(campos_invalidos)}."
        )

    cabecote.montagem_concluida = True
    cabecote.montagem_valvula_exaustao = input_data.valvula_exaustao
    cabecote.montagem_valvula_admissao = input_data.valvula_admissao
    cabecote.montagem_sede_exaustao = input_data.sede_exaustao
    cabecote.montagem_sede_admissao = input_data.sede_admissao
    cabecote.montagem_guia_exaustao = input_data.guia_exaustao
    cabecote.montagem_guia_admissao = input_data.guia_admissao
    cabecote.montagem_cota_c_exaustao = input_data.cota_c_exaustao
    cabecote.montagem_cota_c_admissao = input_data.cota_c_admissao
    cabecote.montagem_data = datetime.datetime.utcnow()
    cabecote.montagem_operador = input_data.operador

    cabecote.status_etapa = "QUALIDADE"

    itens = []
    if input_data.valvula_exaustao or input_data.valvula_admissao:
        v = []
        if input_data.valvula_exaustao: v.append("Exaustão")
        if input_data.valvula_admissao: v.append("Admissão")
        itens.append(f"Válvula ({', '.join(v)})")
    if input_data.sede_exaustao or input_data.sede_admissao:
        s = []
        if input_data.sede_exaustao: s.append("Exaustão")
        if input_data.sede_admissao: s.append("Admissão")
        itens.append(f"Sede ({', '.join(s)})")
    if input_data.guia_exaustao or input_data.guia_admissao:
        g = []
        if input_data.guia_exaustao: g.append("Exaustão")
        if input_data.guia_admissao: g.append("Admissão")
        itens.append(f"Guia ({', '.join(g)})")

    resumo_itens = ", ".join(itens) if itens else "Componentes padrão"
    resumo_cota_c = f"Cota C (Cabeçote-Válvula): Exaustão {input_data.cota_c_exaustao:.2f} mm | Admissão {input_data.cota_c_admissao:.2f} mm"

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="MONTAGEM",
        estagio_destino="QUALIDADE",
        operador=input_data.operador,
        descricao=f"Montagem concluída: {resumo_itens}. {resumo_cota_c}. Encaminhado para Qualidade."
    )
    db.add(mov)
    db.commit()
    db.refresh(cabecote)
    return cabecote


# 7. Registrar Qualidade (Fotos + Geração e Salvamento do Relatório Individual no Banco)
@router.post("/qualidade/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("qualidade"))])
def registrar_qualidade(cabecote_id: int, input_data: schemas.QualidadeInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "QUALIDADE":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Qualidade.")

    cabecote.qualidade_aprovada = input_data.aprovada
    cabecote.qualidade_altura_cilindro = input_data.altura_cilindro
    cabecote.qualidade_fotos_json = json.dumps(input_data.fotos_urls, ensure_ascii=False)
    cabecote.qualidade_observacoes = input_data.observacoes
    cabecote.qualidade_data = datetime.datetime.utcnow()
    cabecote.qualidade_tecnico = input_data.tecnico

    if input_data.aprovada:
        prox = obter_proxima_etapa(cabecote, "QUALIDADE")
        cabecote.status_etapa = prox
        msg_mov = f"Qualidade APROVADA por {input_data.tecnico} ({len(input_data.fotos_urls)} foto(s)). Relatório técnico individual salvo no banco de dados."
    else:
        prox = "MONTAGEM"
        cabecote.status_etapa = prox
        cabecote.montagem_concluida = False
        msg_mov = f"Qualidade REPROVADA por {input_data.tecnico}. Peça retornada para Montagem."

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="QUALIDADE",
        estagio_destino=prox,
        operador=input_data.tecnico,
        descricao=msg_mov
    )
    db.add(mov)
    db.commit()

    # Sempre monta e salva o relatório individual no banco de dados do cabeçote
    if input_data.gerar_relatorio or input_data.aprovada:
        construir_e_salvar_relatorio(db, cabecote)

    if prox == "PRONTO":
        verificar_fechamento_lote(db, cabecote.lote_id)

    db.refresh(cabecote)
    return cabecote


# 8. Registrar Pintura (Foto -> vai direto para PRONTO / Expedição, sem Embalagem)
@router.post("/pintura/{cabecote_id}", response_model=schemas.CabecoteResponse, dependencies=[Depends(requer_permissao("pintura"))])
def registrar_pintura(cabecote_id: int, input_data: schemas.PinturaInput, db: Session = Depends(get_db)):
    cabecote = db.query(models.Cabecote).filter(models.Cabecote.id == cabecote_id).first()
    if not cabecote:
        raise HTTPException(status_code=404, detail="Cabeçote não encontrado.")

    if cabecote.status_etapa != "PINTURA":
        raise HTTPException(status_code=400, detail="O cabeçote não está na etapa de Pintura.")

    cabecote.pintura_concluida = True
    cabecote.pintura_passa = input_data.passa
    cabecote.pintura_operador = input_data.operador
    cabecote.pintura_data = datetime.datetime.utcnow()
    cabecote.pintura_foto_url = input_data.foto_url

    # Sem etapa de embalagem: avança direto para PRONTO (Expedição)
    prox = obter_proxima_etapa(cabecote, "PINTURA")
    cabecote.status_etapa = prox

    mov = models.Movimentacao(
        lote_id=cabecote.lote_id,
        cabecote_id=cabecote.id,
        estagio_origem="PINTURA",
        estagio_destino=prox,
        operador=input_data.operador,
        descricao=f"Pintura concluída ({'APROVADA' if input_data.passa else 'RESSALVA'}) com foto anexada. Peça pronta para Expedição."
    )
    db.add(mov)
    db.commit()

    # Atualiza o relatório individual no banco com os dados da pintura
    construir_e_salvar_relatorio(db, cabecote)

    # Verifica se todo o lote terminou para liberar Expedição
    verificar_fechamento_lote(db, cabecote.lote_id)

    db.refresh(cabecote)
    return cabecote

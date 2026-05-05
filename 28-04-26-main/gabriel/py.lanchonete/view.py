import os
from flask import jsonify, request, make_response
from main import app, get_db_connection
from funcao import (verificar_senha, criptografar, checar_senha,
                    gerar_token, verificar_reuso_senha)

# Configurações de diretório para fotos
UPLOAD_FOLDER = os.path.join(app.config['UPLOAD_FOLDER'], "usuarios")
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

ID_TIPO_ADM = 1
ID_TIPO_GARCOM = 2


@app.route('/criar_usuario', methods=['POST'])
def criar_usuario():
    con = get_db_connection()
    cur = con.cursor()
    try:
        nome = request.form.get('nome')
        email = request.form.get('email')
        senha = request.form.get('senha')
        id_tipo = request.form.get('id_tipo')
        foto = request.files.get('foto')

        # 1. Validação de Nome Obrigatório
        if not nome or not nome.strip():
            return jsonify({'erro': 'O nome é obrigatório.'}), 400

        if not email or not senha or not id_tipo:
            return jsonify({'erro': 'Campos obrigatórios ausentes.'}), 400

        # 2. Uso da função VERIFICAR_SENHA do seu funcao.py
        erro_validacao = verificar_senha(senha)
        if erro_validacao:
            return jsonify({'erro': erro_validacao}), 400

        cur.execute("SELECT id_usuario FROM USUARIO WHERE email = ?", (email,))
        if cur.fetchone():
            return jsonify({'erro': 'E-mail já cadastrado.'}), 409

        senha_hash = criptografar(senha)

        cur.execute("""
                    INSERT INTO USUARIO (nome, id_tipo, email, senha, tentativas_login, bloqueado)
                    VALUES (?, ?, ?, ?, 0, FALSE) RETURNING id_usuario
                    """, (nome, id_tipo, email, senha_hash))

        id_usuario = cur.fetchone()[0]

        if foto:
            extensao = os.path.splitext(foto.filename)[1]
            nome_arquivo = f"perfil_{id_usuario}{extensao}"
            foto.save(os.path.join(UPLOAD_FOLDER, nome_arquivo))

        con.commit()
        return jsonify({"mensagem": "Usuário cadastrado com sucesso!"}), 201
    except Exception as e:
        con.rollback()
        return jsonify({'erro': str(e)}), 500
    finally:
        cur.close()
        con.close()


@app.route('/editar_usuario/<int:id_usuario>', methods=['PUT', 'POST'])
def editar_usuario(id_usuario):
    con = get_db_connection()
    cur = con.cursor()
    try:
        cur.execute("SELECT nome, email, senha, id_tipo FROM USUARIO WHERE id_usuario = ?", (id_usuario,))
        user_data = cur.fetchone()

        if not user_data:
            return jsonify({'erro': 'Usuário não encontrado'}), 404

        nome_atual, email_atual, senha_hash_atual, tipo_atual = user_data

        nome = request.form.get('nome') or nome_atual
        email = request.form.get('email') or email_atual
        id_tipo = request.form.get('id_tipo') or tipo_atual
        senha_nova = request.form.get('senha')
        foto = request.files.get('foto')

        senha_final = senha_hash_atual

        # Lógica para quando o usuário deseja trocar a senha
        if senha_nova and senha_nova.strip() != "":
            # 1. Valida complexidade (Maiúscula, Número, Especial) via funcao.py
            erro_validacao = verificar_senha(senha_nova)
            if erro_validacao:
                return jsonify({'erro': erro_validacao}), 400

            # 2. Verifica se é igual à senha atual
            if checar_senha(senha_nova, senha_hash_atual):
                return jsonify({'erro': 'A nova senha não pode ser igual à atual.'}), 400

            # 3. Verifica reuso (últimas 3 senhas) via funcao.py
            # Nota: Isso exige que você tenha a tabela HISTORICO_SENHAS no banco
            if verificar_reuso_senha(id_usuario, senha_nova, cur):
                return jsonify({'erro': 'Esta senha já foi usada recentemente. Escolha outra.'}), 400

            senha_final = criptografar(senha_nova)

        cur.execute("""
                    UPDATE USUARIO
                    SET nome    = ?,
                        email   = ?,
                        senha   = ?,
                        id_tipo = ?
                    WHERE id_usuario = ?
                    """, (nome, email, senha_final, id_tipo, id_usuario))

        if foto:
            extensao = os.path.splitext(foto.filename)[1]
            nome_arquivo = f"perfil_{id_usuario}{extensao}"
            foto.save(os.path.join(UPLOAD_FOLDER, nome_arquivo))

        con.commit()
        return jsonify({'mensagem': 'Usuário atualizado com sucesso!'}), 200
    except Exception as e:
        con.rollback()
        return jsonify({'erro': str(e)}), 500
    finally:
        cur.close()
        con.close()


@app.route('/login_usuario', methods=['POST'])
def login_usuario():
    con = get_db_connection()
    cur = con.cursor()
    dados = request.get_json(silent=True) or request.form
    email = dados.get('email')
    senha = dados.get('senha')

    try:
        cur.execute('''
                    SELECT id_usuario, senha, nome, id_tipo, tentativas_login, bloqueado
                    FROM USUARIO
                    WHERE email = ?
                    ''', (email,))
        user = cur.fetchone()

        if not user:
            return jsonify({'erro': 'Usuário não encontrado'}), 404

        id_user, senha_banco, nome, id_tipo, tentativas, bloqueado = user

        if bloqueado:
            return jsonify({'erro': 'Usuário bloqueado. Contate o Administrador.'}), 403

        # Uso da função CHECAR_SENHA do seu funcao.py
        if checar_senha(senha, senha_banco):
            cur.execute("UPDATE USUARIO SET tentativas_login = 0 WHERE id_usuario = ?", (id_user,))
            con.commit()

            token = gerar_token(id_user)  # Passando ID conforme seu payload no funcao.py
            return jsonify({
                'mensagem': f'Bem-vindo {nome}!',
                'token': token,
                'id_tipo': id_tipo,
                'id_usuario': id_user
            }), 200
        else:
            nova_tentativa = tentativas + 1
            if int(id_tipo) == ID_TIPO_GARCOM:
                if nova_tentativa >= 3:
                    cur.execute("UPDATE USUARIO SET tentativas_login = ?, bloqueado = TRUE WHERE id_usuario = ?",
                                (nova_tentativa, id_user))
                    msg = "Senha incorreta. Usuário bloqueado!"
                else:
                    cur.execute("UPDATE USUARIO SET tentativas_login = ? WHERE id_usuario = ?",
                                (nova_tentativa, id_user))
                    msg = f"Senha incorreta. Tentativa {nova_tentativa} de 3."
            else:
                msg = "Senha incorreta."

            con.commit()
            return jsonify({'erro': msg}), 401
    finally:
        cur.close()
        con.close()



@app.route('/logout', methods=['POST'])
def logout():
    resp = make_response(jsonify({'mensagem': 'Sessão encerrada'}), 200)
    resp.delete_cookie('access_token')
    return resp
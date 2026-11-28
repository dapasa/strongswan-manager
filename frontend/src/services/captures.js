import api from './api'

export const capturesService = {
  async list(params = {}) {
    const q = new URLSearchParams()
    if (params.server_id) q.set('server_id', params.server_id)
    if (params.limit) q.set('limit', params.limit)
    const qs = q.toString() ? `?${q}` : ''
    const res = await api.get(`/captures${qs}`)
    return res.data
  },

  async start(data) {
    const res = await api.post('/captures', data)
    return res.data
  },

  async getOne(captureId) {
    const res = await api.get(`/captures/${captureId}`)
    return res.data
  },

  async readOutput(captureId) {
    const res = await api.get(`/captures/${captureId}/output`)
    return res.data
  },

  async delete(captureId) {
    await api.delete(`/captures/${captureId}`)
  },
}
